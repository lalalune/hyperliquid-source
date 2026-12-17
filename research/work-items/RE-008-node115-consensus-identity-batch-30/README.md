# RE-008-node115-consensus-identity-batch-30

Clean-room Rust (`rustc +1.95.0`) whole-FDE byte-exact rebuild of **8** previously unmatched `#115` `consensus` `.eh_frame` FDEs (**1,845 bytes**, **1,775 raw-equal bytes**, **0 non-relocation mismatches**, **23 verified relocations**, **1,845 single-byte corruption controls**) targeting Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope (all 8 in `RE-008-node115-consensus-mapped-inventory/inventory.tsv`)

| `#115` FDE | Size | Raw equal | Relocs | Role |
|---|---:|---:|---:|---|
| `0x4dffb70..0x4dffc35` | 197 B | 193 B | 1 | `BTreeSet<[u8; 20]>::contains` (20-byte address set lookup) |
| `0x5a722f0..0x5a72356` | 102 B | 95 B | 2 | Stack-init + 5-pointer call wrapper (consensus server helper) |
| `0x5a47350..0x5a473b1` | 97 B | 86 B | 4 | 2-level coroutine drop (`+0xf70`/`+0xf6a`/`+0xf69` flag reset) |
| `0x5a3a2c0..0x5a3a35e` | 158 B | 135 B | 8 | Coroutine drop (`+0xcfc`: `+0x150`, `+0x80`, `String@+0x118`) |
| `0x26d4280..0x26d4376` | 246 B | **246 B** | 0 | `insertion_sort_shift_left` on `(u64, &(i32, u32, u32))` (`node115-indirect-triplet-insert`) |
| `0x5b2b500..0x5b2b5df` | 223 B | 198 B | 8 | Verify two-`Arc` owner bundle (`node115-certificate-caller/owners.rs`) |
| `0x5b2d510..0x5b2d648` | 312 B | **312 B** | 0 | `Vec<([u8; 20], [u8; 12])>::dedup_by` keep-last (`node115-adjacent-last`) |
| `0x5b2d310..0x5b2d50e` | 510 B | **510 B** | 0 | `Vec<([u8; 20], [u8; 42])>::dedup_by` keep-last (62-byte record compaction) |

## Verification

- `python3 research/work-items/RE-008-node115-consensus-identity-batch-30/verify.py`
- Verifies all 8 `#115` `.eh_frame` FDE bounds, exact `S + A - P` relocation predictions (`linked == actual`), 5 `.rela.dyn` GOT slots (`0x64e0990`, `0x64df4a0`, `0x64df4c0`, `0x64e4f98`, `0x64e4fa0`), `memcmp` dynamic import (`0x64dfb50`), all `1,845` single-byte corruption controls, bit-for-bit determinism across two fresh independent builds, and a negative source mutation control (removing `std::mem::swap` in `trigger_dedup_32`).
- Zero `crates.io` or external dependencies (pure `std` clean-room MIT Rust).
