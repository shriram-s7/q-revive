"""Milestone 1 tests: cryptographic core (FULL_KEX, RESUME, ratchet, AES-128-CTR)."""

from __future__ import annotations

import pytest

from backend.crypto import (
    AES128_KEY_LEN,
    AuthMode,
    DataPlanePacket,
    EpochRollbackError,
    FullKexAuthError,
    FullKexFin,
    FullKexInit,
    FullKexMode,
    FullKexResp,
    MacVerificationError,
    OltFullKexHandshake,
    OltResumeSession,
    OnuFullKexHandshake,
    OnuResumeState,
    ReplayDetectedError,
    ResumeAck,
    ResumeReq,
    ResumeResp,
    RsExpiredError,
    RsMissingError,
    aes128_ctr_decrypt,
    aes128_ctr_encrypt,
    create_psk_credential,
    derive_resume_session_key,
    get_pqc_info,
)
from backend.crypto.pqc import mldsa65_keygen


def _run_full_kex(
    onu_id: str,
    *,
    mode: FullKexMode,
    auth_mode: AuthMode = AuthMode.PSK,
    now: float = 100.0,
    rs_lifetime: float = 86400.0,
):
    psk = create_psk_credential(onu_id) if auth_mode == AuthMode.PSK else None
    if auth_mode == AuthMode.MLDSA65:
        olt_pk, olt_sk = mldsa65_keygen()
        onu_pk, onu_sk = mldsa65_keygen()
    else:
        olt_pk = olt_sk = onu_pk = onu_sk = None

    onu = OnuFullKexHandshake(
        onu_id,
        mode=mode,
        auth_mode=auth_mode,
        psk=psk,
        onu_mldsa_sk=onu_sk,
        olt_mldsa_pk=olt_pk,
        rs_lifetime=rs_lifetime,
    )
    olt = OltFullKexHandshake(
        psk=psk,
        olt_mldsa_sk=olt_sk,
        onu_mldsa_pk=onu_pk,
        rs_lifetime=rs_lifetime,
    )

    init_msg = FullKexInit.from_bytes(onu.create_init().to_bytes())
    resp_msg = FullKexResp.from_bytes(olt.process_init(init_msg, now=now).to_bytes())
    fin_msg, onu_keys = onu.process_resp(resp_msg, now=now)
    fin_wire = FullKexFin.from_bytes(fin_msg.to_bytes())
    olt_keys = olt.process_fin(fin_wire)
    return onu_keys, olt_keys, init_msg, resp_msg, fin_wire


def test_pqc_runtime_sizes() -> None:
    info = get_pqc_info()
    assert info.mlkem_ek_size == 1184
    assert info.mlkem_ct_size == 1088
    assert info.mlkem_ss_size == 32
    assert info.mldsa_pk_size > 0
    assert info.mldsa_sig_size > 0


@pytest.mark.parametrize("mode", [FullKexMode.CLASSICAL, FullKexMode.HYBRID])
@pytest.mark.parametrize("auth_mode", [AuthMode.PSK, AuthMode.MLDSA65])
def test_full_kex_identical_keys_and_sizes(
    mode: FullKexMode, auth_mode: AuthMode
) -> None:
    onu_keys, olt_keys, init_msg, resp_msg, fin_msg = _run_full_kex(
        "onu-0001", mode=mode, auth_mode=auth_mode, now=42.0
    )

    assert onu_keys.session_key == olt_keys.session_key
    assert len(onu_keys.session_key) == AES128_KEY_LEN
    assert onu_keys.control_mac_key == olt_keys.control_mac_key
    assert len(onu_keys.control_mac_key) == 32
    assert onu_keys.resumption_secret == olt_keys.resumption_secret
    assert len(onu_keys.resumption_secret) == 32
    assert onu_keys.transcript_hash == olt_keys.transcript_hash
    assert onu_keys.epoch == olt_keys.epoch == 0
    assert onu_keys.rs_expiry == olt_keys.rs_expiry == pytest.approx(42.0 + 86400.0)

    # Wire sizes must reflect real serialized bytes
    if mode == FullKexMode.HYBRID:
        assert init_msg.size_bytes > 1200
        assert resp_msg.size_bytes > 1100
    else:
        assert init_msg.size_bytes < 100
        assert resp_msg.size_bytes < 200 if auth_mode == AuthMode.PSK else True
    assert fin_msg.size_bytes > 0


def test_full_kex_rejects_tampered_mac_o_and_mac_u() -> None:
    onu_id = "onu-0002"
    psk = create_psk_credential(onu_id)
    onu = OnuFullKexHandshake(onu_id, mode=FullKexMode.HYBRID, psk=psk)
    olt = OltFullKexHandshake(psk=psk)

    init_msg = onu.create_init()
    resp = olt.process_init(init_msg, now=10.0)

    # Tamper mac_O
    bad_mac_o = bytes([resp.mac_o[0] ^ 0xFF]) + resp.mac_o[1:]
    tampered_resp = FullKexResp(
        mode=resp.mode,
        auth_mode=resp.auth_mode,
        x25519_pk_o=resp.x25519_pk_o,
        mlkem_ct=resp.mlkem_ct,
        nonce_o=resp.nonce_o,
        mac_o=bad_mac_o,
    )
    with pytest.raises(FullKexAuthError):
        onu.process_resp(tampered_resp, now=10.0)

    # Valid resp, tamper mac_U
    fin, _ = onu.process_resp(resp, now=10.0)
    bad_mac_u = bytes([fin.mac_u[0] ^ 0xFF]) + fin.mac_u[1:]
    with pytest.raises(FullKexAuthError):
        olt.process_fin(FullKexFin(mac_u=bad_mac_u))


def test_resume_multi_epoch_and_aes_ctr_traffic() -> None:
    onu_id = "onu-0010"
    onu_keys, olt_keys, _, _, _ = _run_full_kex(
        onu_id, mode=FullKexMode.HYBRID, now=100.0
    )

    # AES-128-CTR works immediately after FULL_KEX
    pkt0 = DataPlanePacket.encrypt(
        onu_id=onu_id,
        key=onu_keys.session_key,
        epoch=0,
        seq=1,
        plaintext=b"hello after full_kex",
        method="full_kex_hybrid",
    )
    assert pkt0.decrypt(olt_keys.session_key) == b"hello after full_kex"

    onu_state = OnuResumeState(
        onu_id,
        resumption_secret=onu_keys.resumption_secret,
        epoch=onu_keys.epoch,
        rs_expiry=onu_keys.rs_expiry,
    )
    olt_state = OltResumeSession(
        onu_id,
        resumption_secret=olt_keys.resumption_secret,
        epoch=olt_keys.epoch,
        rs_expiry=olt_keys.rs_expiry,
    )

    prev_session_keys = [onu_keys.session_key]
    for expected_epoch in (1, 2, 3):
        req = ResumeReq.from_bytes(
            olt_state.create_req(now=200.0 + expected_epoch).to_bytes()
        )
        resp = ResumeResp.from_bytes(
            onu_state.handle_req(req, now=200.0 + expected_epoch).to_bytes()
        )
        ack, olt_resumed = olt_state.handle_resp(resp, now=200.0 + expected_epoch)
        ack_wire = ResumeAck.from_bytes(ack.to_bytes())
        onu_resumed = onu_state.handle_ack(ack_wire)

        assert onu_resumed.epoch == olt_resumed.epoch == expected_epoch
        assert onu_resumed.session_key == olt_resumed.session_key
        assert onu_resumed.control_mac_key == olt_resumed.control_mac_key
        assert onu_resumed.next_resumption_secret == olt_resumed.next_resumption_secret
        assert onu_resumed.session_key not in prev_session_keys
        prev_session_keys.append(onu_resumed.session_key)

        # Verify wire sizes of RESUME are dramatically smaller than hybrid FULL_KEX
        assert req.size_bytes + resp.size_bytes + ack_wire.size_bytes < 200

        # AES-128-CTR traffic decrypts correctly after key switch
        msg = f"telemetry frame epoch={expected_epoch}".encode("utf-8")
        pkt = DataPlanePacket.encrypt(
            onu_id=onu_id,
            key=onu_resumed.session_key,
            epoch=expected_epoch,
            seq=10 + expected_epoch,
            plaintext=msg,
            method="resume",
        )
        assert pkt.decrypt(olt_resumed.session_key) == msg


def test_resume_ratchet_prevents_old_and_new_rs_cross_derivation() -> None:
    onu_id = "onu-0020"
    onu_keys, olt_keys, _, _, _ = _run_full_kex(
        onu_id, mode=FullKexMode.HYBRID, now=0.0
    )
    rs0 = onu_keys.resumption_secret

    onu_state = OnuResumeState(
        onu_id,
        resumption_secret=rs0,
        epoch=0,
        rs_expiry=onu_keys.rs_expiry,
    )
    olt_state = OltResumeSession(
        onu_id,
        resumption_secret=olt_keys.resumption_secret,
        epoch=0,
        rs_expiry=olt_keys.rs_expiry,
    )

    # Epoch 1 RESUME
    req1 = olt_state.create_req(now=10.0)
    resp1 = onu_state.handle_req(req1, now=10.0)
    ack1, olt_r1 = olt_state.handle_resp(resp1, now=10.0)
    onu_r1 = onu_state.handle_ack(ack1)
    rs1 = onu_r1.next_resumption_secret
    assert rs1 != rs0

    # New RS (rs1) CANNOT derive old session key (epoch 1 was derived from rs0)
    forged_old_key = derive_resume_session_key(
        rs1,
        nonce_o=req1.nonce_o,
        nonce_u=resp1.nonce_u,
        onu_id=onu_id,
        epoch=1,
    )
    assert forged_old_key != onu_r1.session_key

    # Epoch 2 RESUME
    req2 = olt_state.create_req(now=20.0)
    resp2 = onu_state.handle_req(req2, now=20.0)
    ack2, olt_r2 = olt_state.handle_resp(resp2, now=20.0)
    onu_r2 = onu_state.handle_ack(ack2)

    # Old RS (rs0) CANNOT derive new session key (epoch 2)
    forged_new_key = derive_resume_session_key(
        rs0,
        nonce_o=req2.nonce_o,
        nonce_u=resp2.nonce_u,
        onu_id=onu_id,
        epoch=2,
    )
    assert forged_new_key != onu_r2.session_key


def test_resume_rejects_replay_rollback_and_tampered_mac() -> None:
    onu_id = "onu-0030"
    onu_keys, olt_keys, _, _, _ = _run_full_kex(
        onu_id, mode=FullKexMode.HYBRID, now=0.0
    )
    onu_state = OnuResumeState(
        onu_id,
        resumption_secret=onu_keys.resumption_secret,
        epoch=0,
        rs_expiry=onu_keys.rs_expiry,
    )
    olt_state = OltResumeSession(
        onu_id,
        resumption_secret=olt_keys.resumption_secret,
        epoch=0,
        rs_expiry=olt_keys.rs_expiry,
    )

    # Complete epoch 1
    req1 = olt_state.create_req(now=10.0)
    resp1 = onu_state.handle_req(req1, now=10.0)
    ack1, _ = olt_state.handle_resp(resp1, now=10.0)
    onu_state.handle_ack(ack1)

    # 1. Replaying recorded RESUME_RESP (no pending challenge) -> rejected
    with pytest.raises(ReplayDetectedError):
        olt_state.handle_resp(resp1, now=15.0)

    # 2. Replaying recorded RESUME_RESP during a new challenge (epoch 2) -> rejected
    req2 = olt_state.create_req(now=20.0)
    with pytest.raises(ReplayDetectedError):
        olt_state.handle_resp(resp1, now=20.0)

    # 3. Epoch rollback on ONU (epoch <= stored epoch 1) -> rejected
    rollback_req = ResumeReq(onu_id=onu_id, epoch=1, nonce_o=req1.nonce_o)
    with pytest.raises(EpochRollbackError):
        onu_state.handle_req(rollback_req, now=20.0)
    zero_req = ResumeReq(onu_id=onu_id, epoch=0, nonce_o=req1.nonce_o)
    with pytest.raises(EpochRollbackError):
        onu_state.handle_req(zero_req, now=20.0)

    # 4. Tampered MAC in RESUME_RESP -> rejected
    resp2 = onu_state.handle_req(req2, now=20.0)
    bad_mac = bytes([resp2.mac[0] ^ 0xFF]) + resp2.mac[1:]
    tampered_resp = ResumeResp(
        onu_id=resp2.onu_id,
        epoch=resp2.epoch,
        nonce_u=resp2.nonce_u,
        mac=bad_mac,
    )
    with pytest.raises(MacVerificationError):
        olt_state.handle_resp(tampered_resp, now=20.0)


def test_resume_rejects_tampered_ack() -> None:
    onu_id = "onu-0035"
    onu_keys, olt_keys, _, _, _ = _run_full_kex(
        onu_id, mode=FullKexMode.HYBRID, now=0.0
    )
    onu_state = OnuResumeState(
        onu_id,
        resumption_secret=onu_keys.resumption_secret,
        epoch=0,
        rs_expiry=onu_keys.rs_expiry,
    )
    olt_state = OltResumeSession(
        onu_id,
        resumption_secret=olt_keys.resumption_secret,
        epoch=0,
        rs_expiry=olt_keys.rs_expiry,
    )
    req = olt_state.create_req(now=5.0)
    resp = onu_state.handle_req(req, now=5.0)
    ack, _ = olt_state.handle_resp(resp, now=5.0)
    bad_ack = ResumeAck(
        onu_id=ack.onu_id,
        epoch=ack.epoch,
        mac=bytes([ack.mac[0] ^ 0xFF]) + ack.mac[1:],
    )
    with pytest.raises(MacVerificationError):
        onu_state.handle_ack(bad_ack)


def test_missing_or_expired_rs_raises_for_fallback() -> None:
    onu_id = "onu-0040"
    onu_missing = OnuResumeState(onu_id)
    olt_missing = OltResumeSession(onu_id)

    with pytest.raises(RsMissingError):
        olt_missing.create_req(now=0.0)
    with pytest.raises(RsMissingError):
        onu_missing.handle_req(ResumeReq(onu_id=onu_id, epoch=1, nonce_o=b"\x01" * 16), now=0.0)

    onu_keys, olt_keys, _, _, _ = _run_full_kex(
        onu_id, mode=FullKexMode.HYBRID, now=0.0, rs_lifetime=60.0
    )
    onu_exp = OnuResumeState(
        onu_id,
        resumption_secret=onu_keys.resumption_secret,
        epoch=0,
        rs_expiry=onu_keys.rs_expiry,
    )
    olt_exp = OltResumeSession(
        onu_id,
        resumption_secret=olt_keys.resumption_secret,
        epoch=0,
        rs_expiry=olt_keys.rs_expiry,
    )
    with pytest.raises(RsExpiredError):
        olt_exp.create_req(now=61.0)
    with pytest.raises(RsExpiredError):
        onu_exp.handle_req(ResumeReq(onu_id=onu_id, epoch=1, nonce_o=b"\x02" * 16), now=61.0)


def test_aes128_ctr_roundtrip_and_key_separation() -> None:
    key = b"\x11" * 16
    wrong_key = b"\x22" * 16
    pt = b"XGS-PON downstream Ethernet frame payload 1234567890"
    nonce, ct = aes128_ctr_encrypt(key, pt)
    assert ct != pt
    assert aes128_ctr_decrypt(key, nonce, ct) == pt
    assert aes128_ctr_decrypt(wrong_key, nonce, ct) != pt
