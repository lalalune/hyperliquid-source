# RE-009: Node #115 `abci` Behavior Differential Emulation (`tools/x86_115.py`)

- **Component**: `abci` (GitHub Issue #3923)
- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Method**: Offline x86-64 machine-code emulation via shared `tools/x86_115.py` (the captured binary is never executed; bytes are read as data after SHA-256 authentication) paired with live offline Rust differential integration tests (`src/node115-abci/tests/behavior_emulation_115.rs`).

## Emulated Node #115 ABCI Machine-Code Suites (140 Vectors Across 13 Suites / 12 Functions)

Covers all 4 `l1/src/abci/*.rs` source files (`abci_hash.rs`, `engine.rs`, `hash_signature_tracker.rs`, `state.rs`) plus `LtHash` wire serialization and end-to-end `#115` `blake3` 2,048-byte XOF expansion:

| Suite | Node #115 FDE(s) | Vectors | Verified Semantics |
| --- | --- | ---: | --- |
| `lt_hash_blake3_xof` | `0x36c6100` -> `0x160b3a0`/`0x160b0e0`/`0x160ab60`/`0x1609f60` | 18 | Real end-to-end `#115` BLAKE3 2,048-byte XOF expansion across empty, 1B, 32B, 63B, 64B block, 65B, 127B, 128B, 256B, 512B, 1023B, and ABCI/LtHash preimages; matched bit-for-bit against `node115_abci::lt_hash::LtHash::expand_element` (`node115-abci-blake3`). |
| `lt_hash_serialize` | `0x36c5b50` | 17 | Named-key (`[ser+0xb]==1` -> `map_hdr:3`, `n_elements`, `n_bytes`, `hash`, `2048 B`) vs positional (`arr_hdr:3`) MessagePack serialization + error propagation at every stage. |
| `tracker_watermark` | `0x27604d0`, `0x27605d0` | 24 | Running unsigned max watermark `[tracker+0x80]`, seal marker `[tracker+0x90]` iff `height == seal_target`, and saturating prune cutoff `height.saturating_sub(50_000)` (`0xc350`). |
| `engine_end_root` | `0x5a07ec0` | 19 | Post-block root cadence: `mode == 2` bypass (`0x8000000000000000`), `height % 10_000 == 0` magic multiplier (`save_ckpt:periodic`), hardfork `freeze` precedence & underflow panic, and 32-bit & 64-bit (`> 2^32`) periodic cadence `[S+0x39c8]`. |
| `engine_evm_maintenance` | `0x4d98c40` | 6 | Daily EVM checkpoint tar (`flag != 0`, `prev_day` `-1`, `"tar_evm_checkpoints failed: "`) vs prune (`flag == 0`, `keep = 100` `0x64`, `"prune_lowest_evm_checkpoints failed"`). |
| `state_zip_exact_slices` | `0x5618890`, `0x5618990` | 16 | Exact `assert_eq!(lhs.len(), rhs.len())` guard (Location `0x64aa260` on mismatch) and `min(lhs, rhs)` delegation on match. |
| `state_restore_unwrap` | `0x564a680` | 5 | Result discriminant `al & 1` unwrap guard returning `Ok` or panicking with `called Result::unwrap() on an Err value` (`0x92a732`, Location `0x64767d8`). |
| `state_loader_l123` | `0x3c13520` | 6 | Checkpoint loader tag `== 1` (`LOADER_HANDOFF_TAG`) `Ok` handoff vs fallback slot `0x64e73a0`. |
| `state_restore_height` | `0x3c12800` | 9 | Persisted checkpoint height `[S+0x28] == requested` validation (match vs mismatch branch). |
| `abci_hash_live` | `0x2bb37c0` | 5 | State height `[r15+0x28]` read, encode tag `1`, hash slot `0x64e7820`, and emit call `0x2d4c940`. |
| `state_exec_0x1a2_gate` | `0x22ec9b0` | 6 | Action execution status code `0x1a2` (`418` = `ACTION_SUCCESS_CODE`) gate. |
| `state_serialize_opts` | `0x26a2810` | 1 | Serializer options dword `0x01000400` (`named=1`, initial `Vec` `cap=0, ptr=1, len=0`) and height `[S+0x28]` capture. |
| `state_elapsed_f64` | `0x26a2810` | 8 | Exact `#115` `.rodata 0x458d50` (`1e9`) division + `.rodata 0x459010` (`+Inf`) guard matching `elapsed_secs_from_nanos`. |

## Verification & Corruption Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-abci-behavior-emulation/emulate.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_abci_behavior_emulation_115 -v
(cd research/work-items/RE-009-node115-abci-behavior-emulation && sha256sum -c MANIFEST.sha256)
TMPH=$(mktemp -d) && CARGO_HOME="$TMPH" cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test behavior_emulation_115 && rm -rf "$TMPH"
```
