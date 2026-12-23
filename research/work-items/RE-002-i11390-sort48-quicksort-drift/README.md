# RE-002-i11390-sort48-quicksort-drift

- **Issue:** #11390 ("Node #115: match the remaining Rust core, alloc, std and compiler-builtins code")
- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)` (zero external crates; pure two-crate ThinLTO `rlib` + `bin`)
- **Total matched bytes:** **4,676 B** across 2 complete FDE-verified `rust-core` functions (`4,567/4,676` raw-equal, `4,564/4,564` non-relocation equal, **0 non-relocation diffs**, 28/28 relocations verified).

## Matched Windows

| ID | Node #115 Range | Size | Raw-Equal | Non-Reloc | Diffs | Relocs | Build CGU (`lib`/`bin`) | Symbol |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `node115-i11390-sort48-quicksort-4279160` | `0x4279160..0x4279ac1` | 2,401 B | 2,336/2,401 | 2,333/2,333 | 0 | 17 | 4 / 1 | `core::slice::sort::stable::quicksort::quicksort::<s48lib::K, ...>` |
| `node115-i11390-sort48-drift-3de6820` | `0x3de6820..0x3de7103` | 2,275 B | 2,231/2,275 | 2,231/2,231 | 0 | 11 | 1 / 1 | `core::slice::sort::stable::drift::sort::<s48lib::K, ...>` |

## Element Layout and Sibling Context

The 48-byte `Ord` element layout (`struct K { user: [u8; 20], a: enum { A, B(u64) }, b: i64 }`, size 48, align 8) is the same assets account-selector sort key whose smaller helper siblings are already registered in `research/byte-windows/dep-rust-core-p07-drops.json` (`0x435a270` `median3_rec`, `0x43672a0` `sort4_stable`, `0x438af30` `small_sort_general_with_scratch`, `0x4363500` `insert_tail`).

Building `src/lib.rs` as an `rlib` (`-Cembed-bitcode=yes`) and linking `src/main.rs` with `-Clto=thin -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0` reproduces the exact GOT-mediated calls (`0x64e9778 -> 0x4279160` `quicksort`, `0x64dfb50` `memcmp`, `0x64df508` `memcpy`, `0x64df6b8 -> 0x1680e80` `panic_fmt`, `0x64df570 -> 0x16817e0` `slice_index_fail`) and direct `PLT32` calls (`0x438af30` `small_sort_general_with_scratch`, `0x435a270` `median3_rec`, `0x3de6820` `drift::sort`).

Both build configurations were executed twice in clean directories and produced bit-for-bit identical object bodies and relocations.

## Verification

```bash
python3 -B research/work-items/RE-002-i11390-sort48-quicksort-drift/verify.py
(cd research/work-items/RE-002-i11390-sort48-quicksort-drift && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_i11390_sort48_quicksort_drift_115.py
```
