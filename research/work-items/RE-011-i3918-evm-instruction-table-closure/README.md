# RE-011-i3918-evm-instruction-table-closure

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Issue / Component:** `#3918` / `evm` (`dependency: vendored-crates`)
- **Toolchain:** `rustc 1.95.0 (59807616e)`, `#![forbid(unsafe_code)]`, `revm-context =41.0.0`, `revm-database =41.0.0`, `revm-interpreter =41.0.0`, `tikv-jemallocator =0.6.0`

## Summary

Closes the final 3 uncovered `.text` FDEs across both 256-entry HyperEVM instruction tables (`0x6441f00` Table 1 and `0x6441210` Table 2), bringing instruction-table coverage to **512 / 512 (100.00%)**:

| Window ID | Range | Length | Raw-equal | Relocs | Non-reloc diffs | Instruction Table Slot |
|---|---|---:|---:|---:|---:|---|
| `node115-i3918-evm-host-selfdestruct-2991290` | `0x2991290..0x2991cbb` | 2,603 B | 2,511 B (96.47%) | 23 | 0 | `0x6441a08` (Table 2, `0xff SELFDESTRUCT`) |
| `node115-i3918-evm-host-selfdestruct-2991cc0` | `0x2991cc0..0x29926eb` | 2,603 B | 2,511 B (96.47%) | 23 | 0 | `0x64426f8` (Table 1, `0xff SELFDESTRUCT`) |
| `node115-i3918-evm-host-blockhash-2995350` | `0x2995350..0x29956b5` | 869 B | 857 B (98.62%) | 3 | 0 | `0x6441410` (Table 2, `0x40 BLOCKHASH`) |
| **Total** | — | **6,075 B** | **5,879 B (96.77%)** | **49** | **0** | **512 / 512 tables closed** |

## Verification

- Deterministic double-build via `python3 -B verify.py --rebuild`
- 2 source-level negative controls (`control_default_local` for `selfdestruct` default `LocalContext` and `blockhash` owned `CacheDB`)
- 18 byte/structural mutation controls (6 per window)
- 4 Rust unit tests (`cargo +1.95.0 test --offline --locked --workspace`) covering layout offsets, underflow, static-call rejection, cache hit, and halting semantics
