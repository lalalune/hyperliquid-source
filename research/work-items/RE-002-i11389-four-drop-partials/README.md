# RE-002-i11389-four-drop-partials

- **Issue:** #11389 ("Node #115: match the remaining vendored-crate and serde code")
- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)` — pure MIT Rust, **zero external crates** (uses MIT `src/allocator.rs` jemalloc `GlobalAlloc` shim from `RE-001-foundation-entry-2dba5e0/allocator.rs`).
- **Result:** Resolves 4 previously-partial `vendored-crates` drop windows (**614 B total**, `496/614` raw-equal, `490/490` non-relocation equal, **0 non-relocation diffs**, 31/31 relocations verified). Every updated row in `research/byte-windows.json` preserves its `prior_candidate` verbatim. Two fresh builds verified bit-for-bit identical for every body (`bodies.bin` SHA-256 `09fa321f6590189aab6390756769f90cd16c46dbd3446e80787ec1e03412a442`).

## Resolved Windows

| ID | Node #115 Range | Size | Raw-Equal | Non-Reloc | Prior Diffs -> Now | Relocs | Source |
|---|---:|---:|---:|---:|---|---:|---|
| `node115-i3929-hse2-2a93c50` | `0x2a93c50..0x2a93caf` | 95 B | 70/95 | 67/67 | 8 -> 0 | 7 | `src/codec.rs` (`h2::codec::Codec` TLS-wrapped IO field offsets `0x6c0`/`0x6e0`) |
| `node115-i3929-hse2-2aac2a0` | `0x2aac2a0..0x2aac2e0` | 64 B | 52/64 | 52/52 | 8 -> 0 | 3 | `src/h2conn.rs` (`h2::client::Connection` coroutine drop `+0xf20`/`+0x1eb1`/`+0x1eb2`) |
| `node115-i3929-hse2-29efc10` | `0x29efc10..0x29efcc0` | 176 B | 139/176 | 136/136 | 8 -> 0 | 10 | `src/evm.rs` (`revm_context::evm::Evm` `+0x3e0` `Box<[u8; 0xa00]>`, `+0x400` `FrameStack<512B>`) |
| `node115-i3929-hse-1718220` | `0x1718220..0x1718337` | 279 B | 235/279 | 235/235 | 7 -> 0 | 11 | `src/signed7702.rs` (`alloy_consensus::Signed<TxEip7702>` with `bytes 1.11.1` vtable-first layout at `+0x20` and `OnceLock<B256>` at `+0x128`) |

## Verification

```bash
python3 -B research/work-items/RE-002-i11389-four-drop-partials/verify.py
python3 -B research/work-items/RE-002-i11389-four-drop-partials/verify.py --rebuild
(cd research/work-items/RE-002-i11389-four-drop-partials && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests/test_i11389_four_drop_partials_115.py
```
