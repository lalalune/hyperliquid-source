# RE-012-i3927-node-runtime-first-party-logic-wave12

## Target

- **Binary:** `artifacts/node/115/hl-node` (Linux x86-64 `hl-node #115`, `105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Issue / Component:** `#3927` (`node-runtime`)

## Summary

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 reconstruction of **42 brand-new, strictly disjoint first-party `node-runtime` FDEs (`+15,252 B`)** across **21 pure-stdlib templates** (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`):

- **Non-relocation bytes:** `13,600 / 13,600 B` exact (**`0` non-relocation diffs**).
- **Zero-peeking relocation placement:** `306 / 413` relocations placed (`107` masked) -> **`14,861 / 15,252 B` (`97.44%`) byte-for-byte raw-equal** (`+1,136 B` placement gain over unlinked bodies).
- **Newly 100.00% raw-equal FDEs:** `16 / 42` (`4,692 B`).

### Template Breakdown

| Slot | Reconstructed Type | FDEs | Size | Total Bytes | Placed Relocs | 100% Raw-Equal |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `drop_s1363` | `drop_in_place::<S1363>` | 1 | 1,363 B | 1,363 B | 25/29 | 0/1 |
| `drop_s1363b` | `drop_in_place::<S1363b>` | 1 | 1,363 B | 1,363 B | 25/29 | 0/1 |
| `drop_s1282` | `drop_in_place::<S1282>` | 1 | 1,282 B | 1,282 B | 23/26 | 0/1 |
| `drop_s1282b` | `drop_in_place::<S1282b>` | 1 | 1,282 B | 1,282 B | 23/26 | 0/1 |
| `drop_s456` | `drop_in_place::<S456>` | 2 | 456 B | 912 B | 12/12 | 2/2 |
| `drop_s449` | `drop_in_place::<S449>` | 2 | 449 B | 898 B | 12/12 | 2/2 |
| `drop_s433` | `drop_in_place::<S433>` | 2 | 433 B | 866 B | 12/12 | 2/2 |
| `drop_s376` | `drop_in_place::<S376>` | 2 | 376 B | 752 B | 14/36 | 0/2 |
| `drop_s353` | `drop_in_place::<S353>` | 2 | 353 B | 706 B | 22/26 | 0/2 |
| `drop_s258` | `drop_in_place::<S258>` | 2 | 258 B | 516 B | 14/14 | 2/2 |
| `drop_s255b` | `drop_in_place::<S255b>` | 2 | 255 B | 510 B | 8/10 | 0/2 |
| `drop_s248` | `drop_in_place::<S248>` | 2 | 248 B | 496 B | 12/24 | 0/2 |
| `drop_s245` | `drop_in_place::<S245>` | 2 | 245 B | 490 B | 8/10 | 0/2 |
| `drop_s210` | `drop_in_place::<S210>` | 2 | 210 B | 420 B | 4/22 | 0/2 |
| `drop_s206` | `drop_in_place::<S206>` | 2 | 206 B | 412 B | 14/18 | 0/2 |
| `drop_s206b` | `drop_in_place::<S206b>` | 2 | 206 B | 412 B | 17/20 | 0/2 |
| `drop_s199` | `drop_in_place::<S199>` | 2 | 199 B | 398 B | 20/20 | 2/2 |
| `drop_s193` | `drop_in_place::<S193>` | 3 | 193 B | 579 B | 6/27 | 0/3 |
| `drop_s187` | `drop_in_place::<S187>` | 5 | 187 B | 935 B | 10/10 | 5/5 |
| `drop_s167` | `drop_in_place::<S167>` | 2 | 167 B | 334 B | 9/10 | 1/2 |
| `drop_s163` | `drop_in_place::<S163>` | 2 | 163 B | 326 B | 16/20 | 0/2 |

## Zero-Peeking Relocation Discipline

Phase 1 resolves and freezes every placed destination VA **before** reading any target `node-runtime` `.text` byte:
1. Pure ELF `.rela.plt` + `.plt` (`_Unwind_Resume@plt`).
2. Held-out non-`node-runtime` registered windows uniquely inverted through `.rela.dyn` `R_X86_64_RELATIVE` into `.got` (`4` witnesses).
3. Held-out registered non-`node-runtime` direct callees from the sharded registry (`35` witnesses).

All remaining intra-`node-runtime` callees, jump tables, and unpinned GOT entries stay honestly masked in `records.json`.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave12/verify.py --double-build --rust-tests`
- `PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave12_115.py -v`
