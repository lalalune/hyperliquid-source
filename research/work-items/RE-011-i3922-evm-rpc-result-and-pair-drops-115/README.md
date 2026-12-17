# RE-011-i3922-evm-rpc-result-and-pair-drops-115

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **17 previously unmatched Node `#115` `evm-rpc` (`#3922`) `drop_in_place` FDEs (`+1,688 B`, `0` non-relocation diffs)** against `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched Windows (Zero Overlap with `research/byte-windows`)

| Shape | Count | Size Each | Total Bytes | Placed Relocs | Surviving Relocs | Raw-Equal Windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Pair32` (`0x1703ad0`) | 1 | 60 B | 60 B | 2 / 5 | 3 | 0 |
| `Option<Pair32>` (`0x14a81e0..0x22ffec0`) | 8 | 73 B | 584 B | 16 / 40 | 24 | 0 |
| `Result<Bytes, serde_json::Error>` (`0x1703b10`, `0x1704150`, `0x3f1d2a0`, `0x3f21760`) | 4 | 140 B | 560 B | **20 / 20** | **0** | **4 / 4 (100.00%)** |
| `Result<DropEnum22, serde_json::Error>` (`0x1588e50`, `0x1703c40`, `0x26a9c70`, `0x3f1f520`) | 4 | 121 B | 484 B | 20 / 24 | 4 | 0 |
| **Total** | **17** | — | **1,688 B** | **58 / 89** | **31** | **4** |

## Zero-Peeking Relocation Basis

- `_rjem_sdallocx@got` (`0x64df4a0`): unique ELF `.rela.dyn` entry for registered `node115-native-w3-tls-0320`.
- `panic_in_cleanup@got` (`0x64df4c0`): unique ELF `.rela.dyn` entry for registered `node115-std-1680cab`.
- `_Unwind_Resume@plt` (`0x63f0a50`): ELF `.plt` / `.rela.plt` / `.dynsym` / `.dynstr` entry for `_Unwind_Resume`.
- `drop_in_place::<std::io::Error>`: registered non-`evm-rpc` `foundation` windows (`node115-w20-unattributed-*`).
- All 31 per-type inner `DropEnum22` drop calls have no independent witness and are kept honestly masked.
