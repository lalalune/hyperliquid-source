# RE-008 Node #115 Consensus Behavior Emulation & Differential Closure

This packet runs pinned Linux x86-64 node #115 `.text` bytes directly inside the
shared offline x86-64 interpreter `tools/x86_115.py` (never executing the captured
binary) and verifies `src/node115-consensus` against **161** new live emulated
differential vectors across **9** core consensus entry points — complementing the
**174** live emulated `#115` vectors in `RE-008-node115-advance-round-emulation`
(`50`), `RE-008-node115-qc-consume-emulation` (`50`), and
`RE-008-node115-vote-time-emulation` (`74`) for **335 live emulated `#115`
consensus differential vectors across 13 `#115` functions**.

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `consensus` (Issue #3926)

## Emulated Node #115 Entry Points (`vectors.tsv`, 161 vectors)

1. **`strict_two_thirds_quorum_u128` (`0x4d3e1a0..0x4d3e30d`, 28 vectors):** Both
   ring and B-tree `L1Map` representations exercising exact 128-bit `3 * subset > 2 * total`
   arithmetic including `0/0`, exact `2/3` tie rejection (`2/3`, `200/300`, `666/1000`,
   `2e18/3e18`, `0xaaaaaaaaaaaaaaaa / u64::MAX`), and `u64::MAX` overflow boundaries,
   replayed against `has_strict_two_thirds_quorum_u128`.
2. **`signed_msg_serialize` (`0x5823db0..0x58241e1`, 24 vectors):** Executes live `#115`
   size helpers (`0x5966cd0`, `0x5967e80`, `0x5822b90`), variant serializers (`0x5966b90`
   Vote, `0x5967d90` Timeout, `0x5b5b360` PeerMsg), and varint writers (`0x58221e0`,
   `0x5822260`, `0x5821f30`, `0x5822910`) natively with zero serializer stubs across all
   bincode varint boundaries (`0`, `250`, `251`, `252`, `65535`, `65536`, `2^32-1`,
   `2^32`, `u64::MAX`), matched byte-for-byte against `VoteSigningPayload`,
   `TimeoutSigningPayload`, and `PeerMsgSigningPayload`.
3. **`admit_signed_block_b` (`0x2786870..0x2786a19`, 14 vectors):** All 4 niche-tag
   combinations (`+0x18`, `+0xa8` vs `0x8000000000000001`), missing stake set (`0x28`),
   invalid signature short-circuit (`0x01`, proving block rules are never invoked), block
   rule rejections (`0x0d`, `0x29`, `0x2a`, `0x08`), and valid `0x178`-byte acceptance.
4. **`admit_signed_block_a` (`0x57e8970..0x57e8bc5`, 26 vectors):** Missing stake set,
   unknown signer in stake map, secp256k1 recovery failure, block rules rejections, and
   live `#115` 20-byte SIMD `pcmpeqb + pand + pmovmskb == 0xffff` rejection across every
   individual byte position `0..19` of the recovered address.
5. **`admit_signed_timeout` (`0x2786a20..0x2786d57`, 14 vectors):** Missing stake set
   (`0x28`), invalid signature (`0x01`, verifying exact 52-byte variant-2 digest payload),
   hardfork version/round mismatch (`0x00`), round ordering `high_qc_round >= timeout_round`
   (`0x0a`), nested `high_qc` rejections (`0x07`, `0x02`, `0x2c`), and valid `0xe0`-byte accept.
6. **`verify_block_rules` (`0x59d6b80..0x59d70ab`, 21 vectors):** Proposer lookup failure
   (`0x28`), wrong proposer (`0x0d`), tx-hash cap `100` vs `101`/`1000` (`0x29`), duplicate
   tx hash (`0x2a`), QC/TC nested verification, TC + `extra_qc` ordering bounds (`0x0c`),
   and saturating `u64::MAX + 1` round arithmetic.
7. **`verify_tc_outer` (`0x5960390..0x59608a8`, 14 vectors):** Missing stake set (`0x28`),
   unknown signer (`0x2c`), empty signatures (`0x08`), round invariant violations (`0x0b`),
   quorum failure (`0x08`), nested `high_qc` rejection (`0x07`, `0x2c`), bad timeout
   signature (`0x09`), and valid TC acceptance (`0x2e`).
8. **`jailed_validators_lookup` (`0x595c3a0..0x595c5f3`, 14 vectors):** Fast-window
   clamping (`base_jailed + 2000`), `round - 200` lookback, warning threshold
   `max(base_warn + 2000, exec_round + 201)` atomic counter increment, `0x28` missing
   snapshot, and `u64::MAX` saturation boundaries.
9. **`local_timeout_broadcast` (`0x2e154e0..0x2e157b2`, 6 vectors):** `timed_out_current_round`
   flag flip (`+0x8d0 = 1`), outbound `LocalTimeout` (`0x8000000000000002`) push, and
   conditional `LastTimeoutCertificate` (`0x8000000000000003`) clone & push.

Plus real offline `secp256k1` invalid-signature / tampered-payload recovery rejections in
`src/node115-consensus/tests/behavior_emulation_vectors.rs` (public recovery only, zero
private keys) and all 21 registered `consensus` crates verified offline (`0` `crates.io`
registry entries in any `Cargo.lock`).

## Reproduction

```bash
cd research/work-items/RE-008-node115-consensus-behavior-emulation && sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-node115-consensus-behavior-emulation/emulate.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_consensus_behavior_emulation_115 -v
CARGO_BUILD_JOBS=8 RUST_TEST_THREADS=8 cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
