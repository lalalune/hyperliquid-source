# RE-011-i3918-evm-l1-to-evm-native-serializers-115

Clean-room `#![forbid(unsafe_code)]`, zero-external-dependency `rustc 1.95.0` compiled-byte reconstruction of **6 previously unmatched first-party `evm` (`#3918`) FDEs (`+2,325 B`)** for `L1ToEvmNative { wei: U256, user: H160 }` MessagePack (`rmp_serde`) serialization across all 3 Node `#115` CGUs (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched First-Party Windows (Zero Overlap with `research/byte-windows`)

| Window ID | Target VA Range | Size | Relocations Placed (Zero-Peeking) | Surviving Relocs | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-i3918-evm-l1-to-evm-native-vec-22eae20` | `0x22eae20..0x22eaffa` | 474 B | 6 / 7 (`U256::serialize` + `RawVecInner::do_reserve_and_handle` ×5) | 1 (`H160::serialize`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-native-vec-38c1980` | `0x38c1980..0x38c1b5a` | 474 B | 6 / 7 | 1 (`H160::serialize`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-native-vec-5af76d0` | `0x5af76d0..0x5af78aa` | 474 B | 6 / 7 | 1 (`H160::serialize`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-native-write-22eacf0` | `0x22eacf0..0x22eae1d` | 301 B | 7 / 8 (`write_map_len`, `write_array_len`, `write_str` ×2, `U256::serialize`, `"wei"`, `"user"`) | 1 (`H160::serialize`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-native-write-38c1e50` | `0x38c1e50..0x38c1f7d` | 301 B | 7 / 8 | 1 (`H160::serialize`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-native-write-5af78b0` | `0x5af78b0..0x5af79dd` | 301 B | 7 / 8 | 1 (`H160::serialize`) | **0** |

## Zero-Peeking Relocation Basis

- All 18 non-`evm` callee addresses (`U256::serialize`, `RawVecInner::do_reserve_and_handle`, `write_map_len`, `write_array_len`, `write_str`) are resolved directly from registered non-`evm` windows in `byte_progress.load_registry(ROOT)`.
- All 6 `.rodata` key labels are resolved via blind section scans (`weiL1ToEvmNative` exact 2-hit scan for CGU 0/1, `weiEvmTxHashEvmB` 1-hit singleton for CGU 2, `userstarPathSome` 1-hit singleton for all 3 CGUs).
- The 6 `H160::serialize` calls have no independent non-`evm` witness yet and are kept honestly masked (`6` surviving relocations total, `39/45` placed, `0` non-relocation diffs).
- Every placed relocation passes `+8 B` shift rejection, `1`-bit flip rejection, exact unlinked-byte reversibility, and deterministic `--double-build` verification under `rustc 1.95.0`.
