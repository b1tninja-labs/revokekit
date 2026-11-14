"""OCSP response parsing, CertID matching, signer authorization and signature (RFC 6960 sec. 4.2)."""

from __future__ import annotations

import datetime

import asn1core
import pytest
import sigwire.verify
from cryptography import x509
from cryptography.x509 import ocsp
from pki_helpers import (
    DAY,
    GOOD_STATUS,
    HOUR,
    NOW,
    make_ca,
    make_delegate,
    make_leaf,
    ocsp_response,
    ocsp_response_multi,
    revoked_status,
    single_response,
)

from revokekit import nonce as nonce_module
from revokekit import response
from revokekit.errors import (
    CrlError,
    ResponderNotAuthorized,
    ResponseError,
    ResponseStatusError,
    SignatureInvalid,
    SignaturePolicyRefused,
)
from revokekit.request import certid

CA = make_ca()
LEAF = make_leaf(CA)
OTHER = make_leaf(CA, serial=1002, common_name="other.example")
DELEGATE = make_delegate(CA)


def _good(leaf=LEAF, **kw):
    return single_response(leaf, CA, **kw)


def _verify(raw, **kw):
    kw.setdefault("at", NOW)
    return response.parse_and_verify(raw, LEAF.parsed, CA.parsed, **kw)


def test_basic_response_keeps_tbs_response_data_bytes():
    raw = ocsp_response(CA, [_good()])
    parsed = response.parse(raw)
    assert parsed.status_name == "successful"
    basic = parsed.basic
    assert basic is not None
    # The signed region is the slice of the input, byte for byte, not a re-encoding.
    assert basic.tbs_response_data in raw
    top, _ = asn1core.decode(raw, der=True)
    inner, _ = asn1core.decode(top.children[1].children[0].children[1].content(), der=True)
    assert basic.tbs_response_data == inner.children[0].raw
    assert basic.responder.by_key is not None
    assert basic.produced_at.tzinfo is not None
    (single,) = basic.responses
    assert single.status == "good"
    assert single.cert_id.serial == LEAF.parsed.serial
    assert single.next_update is not None


def test_unsuccessful_status_carries_no_response_bytes():
    parsed = response.parse(bytes.fromhex("30030a0106"))
    assert parsed.status_name == "unauthorized"
    assert parsed.basic is None
    with pytest.raises(ResponseStatusError) as caught:
        response.parse_and_verify(bytes.fromhex("30030a0103"), LEAF.parsed, CA.parsed, at=NOW)
    assert caught.value.status == 3
    # RFC 6960 sec. 4.2.1: an error status leaves responseBytes unset; successful needs them;
    # status 4 is "not used".
    good = ocsp_response(CA, [_good()])
    with_bytes = bytearray(good)
    with_bytes[with_bytes.index(0x0A) + 2] = 6  # ENUMERATED successful(0) -> unauthorized(6)
    with pytest.raises(ResponseError, match="must not carry responseBytes"):
        response.parse(bytes(with_bytes))
    with pytest.raises(ResponseError, match="carries responseBytes"):
        response.parse(bytes.fromhex("30030a0100"))
    with pytest.raises(ResponseError, match="not defined"):
        response.parse(bytes.fromhex("30030a0104"))
    with pytest.raises(ResponseError, match="trailing"):
        response.parse(bytes.fromhex("30030a010600"))


def test_every_single_response_certid_is_compared():
    # RFC 9919 sec. 3.2.1: one SingleResponse per CertID hash; the wanted one is not first.
    raw = ocsp_response_multi(
        CA,
        [
            (certid(OTHER.parsed, CA.parsed), GOOD_STATUS, None),
            (certid(LEAF.parsed, CA.parsed, hash_name="sha1"), GOOD_STATUS, None),
            (certid(LEAF.parsed, CA.parsed), GOOD_STATUS, None),
        ],
    )
    basic = response.parse(raw).basic
    assert basic is not None
    assert len(basic.responses) == 3
    assert response.match(basic, LEAF.parsed, CA.parsed).cert_id.serial == LEAF.parsed.serial
    # The other serial is found too, and an unlisted certificate is not.
    assert response.match(basic, OTHER.parsed, CA.parsed).cert_id.serial == 1002
    stranger = make_leaf(CA, serial=4242)
    with pytest.raises(ResponseError, match="no SingleResponse"):
        response.match(basic, stranger.parsed, CA.parsed)
    # Same serial under another issuer is not a match: the name and key hashes differ.
    other_ca = make_ca("Another CA")
    twin = make_leaf(other_ca, serial=LEAF.parsed.serial)
    with pytest.raises(ResponseError, match="no SingleResponse"):
        response.match(basic, twin.parsed, other_ca.parsed)


def test_matching_singles_that_disagree_are_refused():
    raw = ocsp_response_multi(
        CA,
        [
            (certid(LEAF.parsed, CA.parsed), GOOD_STATUS, None),
            (
                certid(LEAF.parsed, CA.parsed, hash_name="sha1"),
                revoked_status(NOW - DAY),
                None,
            ),
        ],
    )
    basic = response.parse(raw).basic
    assert basic is not None
    with pytest.raises(ResponseError, match="disagree"):
        response.match(basic, LEAF.parsed, CA.parsed)


def test_revoked_carries_time_and_reason():
    raw = ocsp_response(
        CA,
        [
            _good(
                status=ocsp.OCSPCertStatus.REVOKED,
                revocation_time=NOW - DAY,
                reason=x509.ReasonFlags.key_compromise,
            )
        ],
    )
    verified = _verify(raw)
    assert verified.status == "revoked"
    assert verified.single.revocation_reason == 1
    assert verified.single.revocation_time == NOW - DAY


def test_extended_revoked_is_not_good():
    # RFC 6960 sec. 2.2 and 4.4.8: "revoked" for a non-issued certificate is hold + 1970-01-01.
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
    raw = ocsp_response(
        CA,
        [
            _good(
                status=ocsp.OCSPCertStatus.REVOKED,
                revocation_time=epoch,
                reason=x509.ReasonFlags.certificate_hold,
            )
        ],
        extended_revoke=True,
    )
    verified = _verify(raw)
    assert verified.response.basic is not None
    assert verified.response.basic.extended_revoke
    assert verified.single.is_non_issued_signal
    assert verified.status == "revoked"
    assert verified.status != "good"
    plain = ocsp_response(CA, [_good()])
    assert not response.parse(plain).basic.extended_revoke


def test_signature_is_over_stored_tbs_bytes():
    raw = ocsp_response(CA, [_good()])
    verified = _verify(raw)
    assert verified.signature.scheme == "ecdsa"
    assert verified.signer.kind == "ca"
    # Flip one bit inside tbsResponseData: the stored bytes change and the signature fails.
    basic = response.parse(raw).basic
    assert basic is not None
    at = raw.index(basic.tbs_response_data) + len(basic.tbs_response_data) - 5
    tampered = bytearray(raw)
    tampered[at] ^= 0x01
    with pytest.raises(SignatureInvalid):
        _verify(bytes(tampered))
    # A signature made by some other key under the CA's name does not verify either.
    forger = make_ca("Test CA")
    with pytest.raises((SignatureInvalid, ResponderNotAuthorized)):
        _verify(ocsp_response(forger, [_good()], by_key=False))


def test_rsa_signed_response_verifies_and_a_policy_can_refuse_it():
    rsa_ca = make_ca("RSA CA", kind="rsa")
    rsa_leaf = make_leaf(rsa_ca, kind="rsa")
    single = single_response(rsa_leaf, rsa_ca)
    raw = ocsp_response(rsa_ca, [single])
    verified = response.parse_and_verify(raw, rsa_leaf.parsed, rsa_ca.parsed, at=NOW)
    assert verified.signature.scheme == "rsa-pkcs1v15"
    with pytest.raises(SignaturePolicyRefused):
        response.parse_and_verify(
            raw, rsa_leaf.parsed, rsa_ca.parsed, at=NOW, policy=sigwire.verify.Policy("nothing")
        )


def test_by_name_responder_is_identified_by_name():
    raw = ocsp_response(CA, [_good()], by_key=False)
    basic = response.parse(raw).basic
    assert basic is not None
    assert basic.responder.by_name is not None
    assert _verify(raw).signer.kind == "ca"


def test_delegate_must_be_issued_by_the_ca_with_ocspsigning():
    single = [_good()]
    ok = ocsp_response(DELEGATE, single, include_certs=[DELEGATE])
    verified = _verify(ok)
    assert verified.signer.kind == "delegate"
    assert verified.signer.nocheck

    # A delegate whose certificate was not shipped cannot be found.
    with pytest.raises(ResponderNotAuthorized, match="no certificate"):
        _verify(ocsp_response(DELEGATE, single))
    # ...unless the caller supplies it out of band.
    assert _verify(
        ocsp_response(DELEGATE, single), responder_certs=[DELEGATE.parsed]
    ).signer.kind == ("delegate")

    # No id-kp-OCSPSigning: a certificate from the CA is not thereby a responder.
    no_eku = make_delegate(CA, ocsp_signing=False, serial=2002)
    with pytest.raises(ResponderNotAuthorized, match="OCSPSigning"):
        _verify(ocsp_response(no_eku, single, include_certs=[no_eku]))

    # Issued by someone else: a different CA's delegate, same EKU, signed by the wrong key.
    rogue = make_ca("Rogue CA")
    foreign = make_delegate(rogue, serial=2003, issuer_name=CA.cert.subject)
    with pytest.raises(ResponderNotAuthorized, match="does not verify"):
        _verify(ocsp_response(foreign, single, include_certs=[foreign]))
    foreign_name = make_delegate(rogue, serial=2004)
    with pytest.raises(ResponderNotAuthorized, match="not issued by the CA"):
        _verify(ocsp_response(foreign_name, single, include_certs=[foreign_name]))

    # Expired delegate.
    expired = make_delegate(CA, serial=2005, not_after=NOW - HOUR)
    with pytest.raises(ResponderNotAuthorized, match="not valid"):
        _verify(ocsp_response(expired, single, include_certs=[expired]))

    # A locally configured authority is accepted without the EKU (RFC 6960 sec. 4.2.2.2 item 1).
    configured = _verify(
        ocsp_response(no_eku, single, include_certs=[no_eku]),
        configured_signers=[no_eku.parsed],
    )
    assert configured.signer.kind == "configured"


def test_delegate_without_nocheck_is_reported():
    plain = make_delegate(CA, nocheck=False, serial=2006)
    verified = _verify(
        ocsp_response(plain, [_good()], include_certs=[plain]), accept_unchecked_delegate=True
    )
    assert verified.signer.kind == "delegate"
    assert not verified.signer.nocheck


# --- review B finding 7 (ROADMAP row `rk.ocsp-delegate-revocation`) ------------------------------------
#
# RFC 6960 sec. 4.2.2.2.1: a CA that wants its delegated responder trusted for the lifetime of the
# certificate says so with id-pkix-ocsp-nocheck; otherwise the responder's certificate is checked for
# revocation, by the method the CA names or by the client's local policy. `Signer.nocheck` was recorded
# and never acted on, so a delegate whose key was compromised and revoked kept answering "good".


def test_a_delegate_without_nocheck_is_refused_unless_its_revocation_is_checked_or_waived():
    plain = make_delegate(CA, nocheck=False, serial=2007)
    raw = ocsp_response(plain, [_good()], include_certs=[plain])
    with pytest.raises(ResponderNotAuthorized, match="id-pkix-ocsp-nocheck"):
        _verify(raw)
    seen = []

    def good(cert):
        seen.append(cert.serial)
        return True

    verified = _verify(raw, delegate_check=good)
    assert verified.signer.kind == "delegate"
    assert seen == [2007]
    # Waiving the check is the caller's explicit local policy, the third bullet of the section.
    assert _verify(raw, accept_unchecked_delegate=True).signer.kind == "delegate"


def test_a_delegate_whose_own_status_is_not_good_does_not_speak_for_the_ca():
    plain = make_delegate(CA, nocheck=False, serial=2008)
    raw = ocsp_response(plain, [_good()], include_certs=[plain])
    with pytest.raises(ResponderNotAuthorized, match="revoked"):
        _verify(raw, delegate_check=lambda _cert: False)

    def cannot_say(_cert):
        raise CrlError("no CRL for the responder certificate")

    with pytest.raises(ResponderNotAuthorized, match="could not be checked"):
        _verify(raw, delegate_check=cannot_say)
    # A checker that answers anything but True is a no: truthy values are not "good".
    with pytest.raises(ResponderNotAuthorized):
        _verify(raw, delegate_check=lambda _cert: "good")


def test_nocheck_and_the_cas_own_key_need_no_check_of_the_responder():
    def forbidden(_cert):
        raise AssertionError("the checker must not be called")

    nocheck = ocsp_response(DELEGATE, [_good()], include_certs=[DELEGATE])
    assert _verify(nocheck, delegate_check=forbidden).signer.nocheck
    assert _verify(ocsp_response(CA, [_good()]), delegate_check=forbidden).signer.kind == "ca"


def test_max_age_is_a_parameter_of_parse_and_verify():
    # thisUpdate a year ago with nextUpdate in a year: fresh by RFC 9919 sec. 5, and old by local policy.
    old = _good(this_update=NOW - 365 * DAY, next_update=NOW + 365 * DAY)
    raw = ocsp_response(CA, [old])
    assert _verify(raw).freshness.fresh
    with pytest.raises(ResponseError, match="too_old"):
        _verify(raw, max_age=datetime.timedelta(days=7))
    assert _verify(raw, max_age=datetime.timedelta(days=400)).freshness.fresh


def test_nonce_is_checked_when_one_was_sent():
    sent = bytes(range(32))
    raw = ocsp_response(CA, [_good()], nonce=sent)
    assert _verify(raw, request_nonce=sent).nonce is nonce_module.NonceVerdict.MATCH
    with pytest.raises(ResponseError, match="mismatch"):
        _verify(raw, request_nonce=bytes(32))
    plain = ocsp_response(CA, [_good()])
    assert _verify(plain, request_nonce=sent).nonce is nonce_module.NonceVerdict.ABSENT_ALLOWED
    with pytest.raises(ResponseError, match="nonce"):
        _verify(plain, request_nonce=sent, require_nonce=True)


def test_a_malformed_nonce_is_ignored_when_the_client_sent_none():
    # RFC 9919 sec. 5: "Clients that do not include a nonce in the request MUST ignore any nonce
    # that may be present in the response." The echo was parsed unconditionally, so a malformed
    # one (here zero octets, RFC 9654 sec. 2.1 wants 1 to 128) rejected a response that the
    # client had no reason to read it from (round-18 review F finding 6).
    raw = ocsp_response(CA, [_good()], nonce=b"")
    verified = _verify(raw)
    assert verified.nonce is nonce_module.NonceVerdict.ABSENT_ALLOWED
    # a client that did send a nonce still refuses it
    with pytest.raises(ResponseError, match="malformed nonce"):
        _verify(raw, request_nonce=bytes(range(32)))


def test_require_nonce_without_a_request_nonce_is_refused_at_the_call():
    # `nonce.check(None, ..., require=True)` is ABSENT_ALLOWED by its own contract, so a caller
    # who forgot `request_nonce` had no replay protection and no error (finding 6).
    raw = ocsp_response(CA, [_good()], nonce=bytes(range(32)))
    with pytest.raises(ValueError, match="require_nonce"):
        _verify(raw, require_nonce=True)
    with pytest.raises(ValueError, match="require_nonce"):
        _verify(b"", require_nonce=True)  # before any parsing


def test_hostile_der_in_a_response_raises_only_revokekit_errors():
    # Round-18 review F finding 2: asn1core's own errors (DerViolation, DecodeError,
    # TruncatedError) leaked out of `parse`.
    for raw in (bytes.fromhex("30020a00"), bytes.fromhex("30030a0100")):
        with pytest.raises(ResponseError):
            response.parse(raw)
    revoked = ocsp_response(
        CA,
        [
            _good(
                status=ocsp.OCSPCertStatus.REVOKED,
                revocation_time=NOW - DAY,
                reason=x509.ReasonFlags.key_compromise,
            )
        ],
    )
    refused = 0
    for position in range(len(revoked)):
        for value in (0x00, 0x01, 0x30, 0x80, 0xFF):
            mutated = bytearray(revoked)
            mutated[position] = value
            try:
                response.parse(bytes(mutated))
            except ResponseError:
                refused += 1
    assert refused > 0


def test_stale_or_future_response_is_rejected():
    stale = ocsp_response(CA, [_good(this_update=NOW - 3 * DAY, next_update=NOW - DAY)])
    with pytest.raises(ResponseError, match="stale"):
        _verify(stale)
    future = ocsp_response(CA, [_good(this_update=NOW + DAY, next_update=NOW + 2 * DAY)])
    with pytest.raises(ResponseError, match="not_yet_valid"):
        _verify(future)


def test_malformed_response_is_refused():
    raw = ocsp_response(CA, [_good()])
    for bad in (b"", b"\x30\x80\x00\x00", raw[:-1], raw + b"\x00"):
        with pytest.raises(ResponseError):
            response.parse(bad)
