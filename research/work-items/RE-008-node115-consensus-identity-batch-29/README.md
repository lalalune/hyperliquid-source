# RE-008-node115-consensus-identity-batch-29

Clean-room Rust (`rustc +1.95.0`) whole-FDE byte-exact rebuild of **9** previously unmatched `#115` `consensus` `.eh_frame` FDEs (**1,035 bytes**, **921 raw-equal bytes**, **0 non-relocation mismatches**, **36 verified relocations**, **1,035 single-byte corruption controls**) targeting Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope (all 9 in `RE-008-node115-consensus-mapped-inventory/inventory.tsv`)

| `#115` FDE | Size | Raw equal | Relocs | Role |
|---|---:|---:|---:|---|
| `0x5a8d2d0..0x5a8d2ee` | 30 B | 27 B | 1 | `Arc<()>::drop_slow` (consensus unit-payload release) |
| `0x5a8ddb0..0x5a8dde9` | 57 B | 51 B | 2 | `Arc<String + [u64; 2]>::drop_slow` (consensus named payload release) |
| `0x5a8d420..0x5a8d48d` | 109 B | 96 B | 4 | `Arc<#[repr(align(128))] DropInner>::drop_slow` (128B-aligned inner release) |
| `0x5a8b480..0x5a8b502` | 130 B | 107 B | 7 | `Arc<TwoFieldDrop>::drop_slow` (two-field inner release) |
| `0x5a8d060..0x5a8d150` | 240 B | 217 B | 8 | `Arc<Vec<Elem168> + [u64; 4]>::drop_slow` (vector-element drop) |
| `0x582a020..0x582a098` | 120 B | 103 B | 5 | Bounded 10,000-byte `Debug` wrapper (`0x5941440`) |
| `0x582a0a0..0x582a118` | 120 B | 103 B | 5 | Bounded 10,000-byte `Debug` wrapper (`0x5a2e340`) |
| `0x5a41b00..0x5a41b29` | 41 B | 38 B | 1 | `drop_in_place<String + Option<TaskHandle>>` (consensus task handle drop) |
| `0x5a473c0..0x5a4747c` | 188 B | 179 B | 3 | `drop_in_place<ResetPart + Box<dyn Trait>>` (3-variant boxed trait drop) |

## Verification

- `python3 research/work-items/RE-008-node115-consensus-identity-batch-29/verify.py`
- Verifies all 9 `#115` `.eh_frame` FDE bounds, exact `S + A - P` relocation predictions (`linked == actual`), 4 `.rela.dyn` GOT slots (`0x64df4a0`, `0x64df4c0`, `0x64df6f0`, `0x64e1088`), 2 `.rodata` literals (`0x43b857`, `0x9365e2`), `.data.rel.ro` `TruncWriter` vtable header (`0x64b0ec0`), all `1,035` single-byte corruption controls, bit-for-bit determinism across two fresh independent builds, and a negative source mutation control (`remaining: 10_000` -> `9_999`).
- Zero `crates.io` or external dependencies (pure `std` clean-room MIT Rust).
