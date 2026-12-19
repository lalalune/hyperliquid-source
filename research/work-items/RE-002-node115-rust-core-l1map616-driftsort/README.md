# RE-002: driftsort_main and other generic code for the 616-byte L1Map rows of node 115

- Component: `foundation`; dependencies `rust-core` and `rust-alloc` per window (issue 11390)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 12 complete functions are equal outside relocation fields, and all 81 relocation
  fields resolve equal (callee bodies, data, jemalloc symbols, memcpy and _Unwind_Resume); not linked. The original key and value types are not known.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

| Function | Start VA | Bytes | Dependency | Stand-in instances with this body |
| --- | --- | --- | --- | --- |
| `drop_in_place::<DedupSortedIter<..>>` | 0x4c2f0d0 | 87 | rust-core | 3 |
| `drop_in_place::<DedupSortedIter<..>>` | 0x4c2f510 | 87 | rust-core | 3 |
| `drop_in_place::<DedupSortedIter<..>>` | 0x4c2f8d0 | 87 | rust-core | 3 |
| `core::slice::sort::stable::driftsort_main` | 0x4f38750 | 258 | rust-core | 1 |
| `core::slice::sort::stable::driftsort_main` | 0x4f40a30 | 258 | rust-core | 1 |
| `core::slice::sort::stable::driftsort_main` | 0x4f412d0 | 258 | rust-core | 1 |
| `VecDeque::insert_mut` | 0x57e9ce0 | 286 | rust-alloc | 3 |
| `VecDeque::insert_mut` | 0x57ebc00 | 286 | rust-alloc | 3 |
| `VecDeque::insert_mut` | 0x57eca70 | 286 | rust-alloc | 3 |
| `VecDeque::binary_search_by (L1Map::entry closure)` | 0x57f7350 | 933 | rust-alloc | 1 |
| `<vec::IntoIter<T> as Drop>::drop` | 0x59d0070 | 194 | rust-alloc | 3 |
| `<vec::IntoIter<T> as Drop>::drop` | 0x59d23e0 | 194 | rust-alloc | 3 |

Total 3214 bytes. All are rustc 1.95.0 monomorphizations for 616-byte rows `(K, Observer)`: a key at offset 0 and a
608-byte value whose destructor is the registered 188-byte Observer drop (0x4c331e0, 0x5b20030). The probe
(probe/src/lib.rs) is the layout file of RE-001-node115-foundation-map-wide with the Observer layout of
RE-001-node115-foundation-bucket-run as value, a nested fieldless enum key, and two build devices (below). It is one
crate built with 3 codegen units and ThinLTO against `src/node115-base` (the repo L1Map).

## Observations

- `packet.py --check` (offline.log): every byte outside relocation fields is equal; 81 fields resolve equal;
  180 one-bit changes and 12 one-byte shifts of the compiled bodies are rejected. No field was filled from the target.
- The three `driftsort_main` bodies are byte-identical before relocation and differ only in their callees:
  `drift::sort` 0x4f908d0 (nested enum key), 0x4f60ba0 and 0x4f5a880, and the scratch `Vec` drops 0x4f2de60 and
  0x4f2e8b0 (registered earlier by other packets). Each callee was compared with the target body at its destination.
- The `driftsort_main` callers were found (tools/callers.py, offline.log) from the GOT slots 0x64eba40, 0x64ebaf8 and
  0x64ebb08 (R_X86_64_RELATIVE addends equal to the three starts): 0x5154930 (not registered), and the registered
  `BTreeMap::from_iter` bodies 0x5161e20 and 0x516de50.
- `VecDeque::binary_search_by` 0x57f7350 has no relocation; its closure is `L1Map::entry` of `src/node115-base`.
- Build devices (negative control tools/negative.sh, offline.log): without a standalone `drop_in_place::<DailyLiner>` in a unit, rustc inlines it into the
  `Option<DailyLiner>` drop and the Observer drop there is 144 bytes, so the DedupSortedIter drops call a 144-byte
  callee instead of the target 188 bytes; so do the VecDeque `insert_mut` and IntoIter drops (8 of 12 differ). CASE009 (`u64, DailyLiner` rows, which puts B-tree users of that drop in the
  B-tree unit) and the `DL` statics keep it out of line. They are build devices, not claims about node 115.
- Codegen-unit sweep of the packet source (offline.log, 1, 2, 3, 4, 5, 8 and 16 units): only 3 units give all 12
  with every field equal; in the others one or more `driftsort_main` has a differing callee (diff=1) or no match.

## Inference and limits

- Keys and values are layout stand-ins. A match fixes the row size and alignment, the value destructor at offset 8
  and, for `driftsort_main` and `binary_search_by`, the comparison shape of the key; it does not fix the types or which
  first-party map owns each row. Where the last column is 3, the three stand-in keys give the same body and the label
  names only the first.
- `rust-core` (drop glue, sort) and `rust-alloc` (VecDeque, vec::IntoIter) code is upstream and gets no first-party
  credit. No gate changes.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-l1map616-driftsort
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
