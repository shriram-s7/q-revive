# Q-Revive — Post-Quantum-Ready Fast Key Recovery for Mass Reconnection in PON Networks

**Live demo: https://q-revive.vercel.app** (replay mode, no backend needed)

**Emulation — optical layer simulated; cryptography real.**

Q-Revive is an end-to-end network and cryptography prototype demonstrating why post-quantum key exchange (`X25519 + ML-KEM-768`) amplifies **re-key storms** when thousands of home fibre modems (ONUs) reconnect simultaneously to an OLT after a power outage—and how **key resumption (`RESUME`) with one-way RS ratcheting, priority-tiered token buckets, jittered backoff, and deferred PQC refresh** resolves the storm while protecting against "harvest now, decrypt later" adversaries.

---

## Problem

1. **Today's Naive Recovery:** After a blackout, every ONU initiates a full key exchange simultaneously with fixed timeouts and no jitter.
2. **Post-Quantum Amplification:** NIST FIPS 203 ML-KEM-768 keys/ciphertexts (`1184 B` encapsulation key, `1088 B` ciphertext) expand the hybrid handshake from **179 B** (classical X25519) to **2,451 B** (**52** fragmented 48-byte control frames vs **5**), saturating narrow PON control channels (PLOAM/OMCI) and triggering retry storms.
3. **Harvest Now, Decrypt Later:** Classical X25519 sessions recorded on passive fibre taps today can be decrypted once a future large-scale quantum computer exists.

---

## Protocols Implemented

All key exchange, derivation, MACs, and AES-128-CTR data-plane encryption run using real cryptographic libraries (`pqcrypto` PQClean C extensions for FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65, or `liboqs-python` when available, plus OpenSSL-backed `cryptography` for X25519, HKDF-SHA256, HMAC-SHA256, and AES-128-CTR). Message sizes are measured directly from serialized binary frames—never hardcoded.

### `FULL_KEX` (Normal Join, Fallback, & Deferred Refresh)
1. `ONU -> OLT`: `FULL_KEX_INIT { onu_id, x25519_pk_U (32 B), mlkem_ek_U (1184 B), nonce_U (16 B) }` (`1,244 B` hybrid / `60 B` classical)
2. `OLT -> ONU`: `FULL_KEX_RESP { x25519_pk_O (32 B), mlkem_ct (1088 B), nonce_O (16 B), mac_O }` (`1,172 B` hybrid / `84 B` classical)
3. `ONU -> OLT`: `FULL_KEX_FIN { mac_U }` (`35 B`)

Key derivation:
- `ikm = x25519_shared || mlkem_shared` (`x25519_shared` only in classical variant)
- `th = SHA256(transcript)`
- `master = HKDF(ikm, salt=th, info="qrevive master")`
- `session_key` (`16 B`, `"aes128 session"`), `control_mac_key` (`32 B`, `"control mac"`), `RS` (`32 B`, `"resumption"`), `epoch = 0`.
- Default authentication uses a per-device pre-provisioned registration key (`AuthMode.PSK`, labelled as a prototype simplification); optional `AuthMode.MLDSA65` device signatures are also implemented.

### `RESUME` (Fast Outage Recovery — `141 B` total, `4` control frames)
1. `OLT -> ONU`: `RESUME_REQ { onu_id, epoch+1, nonce_O (16 B) }` (`31 B`)
2. `ONU -> OLT`: `RESUME_RESP { onu_id, epoch+1, nonce_U (16 B), mac = HMAC(RS, transcript) }` (`63 B`)
3. `OLT -> ONU`: `RESUME_ACK { onu_id, epoch+1, mac = HMAC(RS, transcript || "ack") }` (`47 B`)

Both sides derive `session_key = HKDF(RS, salt=nonce_O||nonce_U, info="resume"||onu_id||epoch)`, **ratchet** `RS <- HKDF(RS, info="ratchet")`, and set `epoch <- epoch + 1`. Rollback (`epoch <= stored_epoch`), replay, MAC failure, or missing/expired RS trigger fallback to the low-priority `FULL_KEX` queue and emit security events.

### Deferred PQC Refresh
After recovery finishes, the controller schedules `FULL_KEX` for every resumed ONU spread over `REFRESH_WINDOW` (default `2 h` simulated) using lowest-priority leftover control-plane budget only, replacing `RS` for fresh forward secrecy and PQC protection.

---

## Measured Results (seed 42, `make record`)

| Scenario | Today (naive) T100 | Q-Revive T100 | Q-Revive Tier-1 |
|---|---|---|---|
| Full blackout, classical X25519, 1,024 ONUs | 7.0 s | 7.3 s | 3.0 s |
| Full blackout, hybrid PQC, 1,024 ONUs | 152.1 s | 8.9 s | 3.0 s |
| Flapping power, hybrid PQC, 1,024 ONUs | 161.6 s | 13.3 s | 8.0 s |
| OLT reboot (RS restored from controller DB), 512 ONUs | 87.4 s | 6.0 s | 3.2 s |
| Mass first-join (no RS, so no resumption), 512 ONUs | 93.1 s | 104.2 s | 3.3 s |

Without PQC there is no storm and both methods are about equal. With PQC, naive recovery collapses into a retry storm; Q-Revive stays in seconds. On a cold first-join nothing can be resumed: Q-Revive brings Tier-1 back first and half the fleet back faster, but the last low-priority modems finish later. `backend/tests/test_expected_outcomes.py` asserts these outcomes.

---

## Model Assumptions

Every simulation parameter is surfaced in the UI **Model Assumptions** modal tagged with its source:
- **standard**: 1:64 PON split, FIPS 203 ML-KEM-768 (`ek=1184 B, ct=1088 B, ss=32 B`), RFC 7748 X25519 (`32 B`), AES-128-CTR data cipher.
- **benchmark**: Median of 1,000 real runs from `bench/run_bench.py` saved in `bench/params.json`, plus serialized wire byte counts.
- **assumption**: Control frame payload (`48 B` — verify against ITU-T G.9807.1), per-port (`12 KB/s`, `250 frames/s`) and OLT (`10 KB/s` per port, `200 frames/s` per port) control budgets, optical RTT (`2 ms`), `loss_prob` (`1%`), `OLT_CPU_FACTOR=1.0` across `4` cores, `ONU_CPU_FACTOR=5.0`, tier mix (`1% / 9% / 90%`), `RS_LIFETIME=24 h`, `REFRESH_WINDOW=2 h`.

---

## How to Run

### 1. Run Benchmarks & Tests (Python >= 3.10)
```bash
pip install -r requirements.txt
python -m bench.run_bench --runs 1000
pytest -v -s
```

### 2. Run Live Backend + Frontend
```bash
# Terminal 1 — FastAPI + WebSocket backend
uvicorn backend.api.app:app --host 0.0.0.0 --port 8000 --reload

# Terminal 2 — React + Vite + PixiJS frontend
cd frontend
npm install
npm run dev
```

### 3. Static Replay Deployment (Zero Backend Required)
Compressed replay logs in `runs/*.jsonl.gz` (and `frontend/public/runs/*.jsonl.gz`) can be generated with `python -m backend.export.recorder`. Building `frontend/` (`npm run build`) produces a standalone static site deployable directly to Vercel or GitHub Pages that automatically plays recorded runs in **Replay Mode**.

### 4. Docker Compose
```bash
docker compose up --build
```

---

## Limitations

- **Emulated optical & control layer:** The physical PON optical layer is not modelled; control-channel bandwidth, frame payload sizes, loss probabilities, and OLT/ONU CPU speed factors are documented modelling assumptions.
- **Simplified authentication credential:** `FULL_KEX` defaults to a per-device pre-provisioned symmetric registration key (`PSK`) in `mac_O` / `mac_U` as a prototype simplification (with optional ML-DSA-65 signatures available via flag).
- **Path to production deployment:** A real-world deployment requires a standards-track or vendor-specific PLOAM/OMCI protocol extension (ITU-T G.9807.1 / G.988 family), hardware-backed or tamper-protected non-volatile storage on the ONU for `RS`, and a coordinated OLT/ONU firmware upgrade path.
