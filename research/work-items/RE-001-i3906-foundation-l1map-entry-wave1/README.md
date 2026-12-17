# RE-001-i3906-foundation-l1map-entry-wave1

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **13** previously uncovered first-party
`base/src/l1_map/entry.rs` (`Entry::or_default` and `Entry::or_insert`) `.eh_frame` `.text` FDEs
(`+4,987 B`, `0` non-relocation byte differences across `4,691 / 4,691` non-relocation bytes and
`74` ELF relocations) in Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Attribution & Scope

- **Component:** `foundation` (Issue `#3906`)
- **First-party attribution gate:** Every target FDE carries a verified RIP-relative reference
  to a `.data.rel.ro` `core::panic::Location` record whose file string is `base/src/l1_map/entry.rs`.
- **Zero external dependencies:** Both `crate/` (1-crate `codegen-units = 1`, `6` FDEs / `2,735 B`)
  and `crate_two/` (2-crate thin-LTO cross-CGU ZST-key lane, `7` FDEs / `2,252 B`) use only Rust `std`
  under `#![forbid(unsafe_code)]` and `rustc +1.95.0`.

## Reconstructed FDEs (13 Windows, 4,987 Bytes)

| Start VA | End VA | Size | Lane | Relocs | Semantic Shape |
| --- | --- | ---: | --- | ---: | --- |
| `0x2422a40` | `0x2422b66` | 294 B | `two_crate` | 6 | `Entry::or_default<(), V272>` (CGU 1) |
| `0x2424a20` | `0x2424c2f` | 527 B | `one_crate` | 12 | `Entry::or_insert<[u64; 4], V72UnwindDrop>` |
| `0x3f14dc0` | `0x3f14f1a` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u64>, VecDeque<u64>)>` |
| `0x3f15c10` | `0x3f15db0` | 416 B | `one_crate` | 5 | `Entry::or_default<K16E2, V32Exact>` |
| `0x3f164a0` | `0x3f166d0` | 560 B | `one_crate` | 5 | `Entry::or_default<K64E6, V72>` |
| `0x3f16f70` | `0x3f170ca` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u32>, VecDeque<u32>)>` |
| `0x3f17750` | `0x3f178aa` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u8>, VecDeque<u8>)>` (CGU 1) |
| `0x3f17f20` | `0x3f1807a` | 346 B | `two_crate` | 5 | `Entry::or_default<(), (VecDeque<u8>, VecDeque<u8>)>` (CGU 2) |
| `0x3f18320` | `0x3f184b4` | 404 B | `one_crate` | 5 | `Entry::or_default<K16ReprU8, Vec<u64>>` (CGU 1) |
| `0x3f184c0` | `0x3f185d8` | 280 B | `two_crate` | 5 | `Entry::or_default<(), V40FlagFirst>` |
| `0x3f18ca0` | `0x3f18e48` | 424 B | `one_crate` | 5 | `Entry::or_default<u64, V88>` |
| `0x3f18f90` | `0x3f19124` | 404 B | `one_crate` | 5 | `Entry::or_default<K16ReprU8, Vec<u64>>` (CGU 2) |
| `0x4da5820` | `0x4da5946` | 294 B | `two_crate` | 6 | `Entry::or_default<(), V272>` (CGU 2) |

## Verification

```bash
python3 -O -B research/work-items/RE-001-i3906-foundation-l1map-entry-wave1/verify.py --write --double-build
python3 -O -B -m unittest tests/test_foundation_i3906_l1map_entry_wave1_115.py
cargo +1.95.0 test --manifest-path research/work-items/RE-001-i3906-foundation-l1map-entry-wave1/crate/Cargo.toml --offline --locked
```
