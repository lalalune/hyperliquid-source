# RE-010-i3912-action-wire-len-guards-wave1

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of all **28** contiguous
`action-wire` (`#3912`) collection length-guard FDEs (`<= 10_000`) across both
action-wire codegen blocks (`0x24a44b0..0x24a5750` and `0x57c7a80..0x57c8d20`) in
Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Grounding & Scope

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component:** `action-wire` (`#3912`, 57 direct `E8` call sites in `0x28ce74b..0x28d5aec`,
  `0x2c48b0c..0x2c499c9`, `0x538dcd3..0x539f9a2`, `0x55adecc..0x55b4a89`).
- **Semantics:** Each validator checks `collection.len() > 10_000`, dropping the owned
  collection and returning `Outcome::TooManyElements` (`#[repr(u16)]` discriminant `0x158`)
  when exceeded, or returning `Outcome::Ok(collection)` (discriminant `0x1a2`) otherwise.
- **Compiler & Allocator:** `rustc +1.95.0`, `-C opt-level=3 -C overflow-checks=yes -C codegen-units=4 -C lto=thin`,
  `tikv-jemallocator = "=0.6.0"` (offline `--locked`, `#![forbid(unsafe_code)]`).
- **Zero-peeking Relocation Placement:** `_rjem_sdallocx@got` (`0x64df4a0`) is resolved
  exclusively from `.rela.dyn` (`R_X86_64_RELATIVE` addend `0x635de30`), placing
  `68 / 114` relocations with zero target `.text` reads (`46` per-monomorphization
  `Dying::next` / `drop_in_place` / `<VecDeque as Drop>::drop` `PLT32` calls remain
  honestly masked).

## Reconstructed Families (28 FDEs / 9,384 B)

| Family | Size | Count | Total B | Placed / Total Relocs | Raw-Equal FDEs |
| --- | ---: | ---: | ---: | :---: | ---: |
| `Vec<u64>` (`guard_vec_u64`) | 75 B | 2 | 150 B | 2 / 2 | 2 (100%) |
| `BTreeSet<u64>` (`guard_set_u64`) | 176 B | 2 | 352 B | 0 / 2 | 0 |
| `L1Map<String, u64>` (`guard_l1_str_u64`) | 525 B | 10 | 5,250 B | 40 / 60 | 0 |
| `L1Map<String, (u64, u64)>` (`guard_l1_str_pair`) | 530 B | 2 | 1,060 B | 8 / 12 | 0 |
| `L1Map<u64, VOptStr>` (`guard_l1_u64_optstr`) | 529 B | 2 | 1,058 B | 8 / 12 | 0 |
| `L1Map<[u8; 20], u8>` (`guard_l1_addr20_u8`) | 208 B | 2 | 416 B | 2 / 4 | 0 |
| `L1Map<[u8; 32], u8>` (`guard_l1_hash32_u8`) | 208 B | 2 | 416 B | 2 / 4 | 0 |
| `L1Map<u64, BigDrop40>` (`guard_l1_drop48`, 48 B) | 115 B | 2 | 230 B | 2 / 6 | 0 |
| `L1Map<u64, BigDrop64>` (`guard_l1_drop72`, 72 B) | 115 B | 2 | 230 B | 2 / 6 | 0 |
| `L1Map<u64, BigDrop48>` (`guard_l1_drop56`, 56 B) | 111 B | 2 | 222 B | 2 / 6 | 0 |
| **Total** | | **28** | **9,384 B** | **68 / 114** | **2 (150 B)** |

## Reproduction

```bash
python3 -O -B research/work-items/RE-010-i3912-action-wire-len-guards-wave1/verify.py --double-build --rust-tests --stage
python3 -O -B -m unittest tests/test_action_wire_i3912_len_guards_wave1_115.py
```
