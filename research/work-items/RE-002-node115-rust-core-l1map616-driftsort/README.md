# RE-002: driftsort_main for the 616-byte L1Map rows of node 115

- Component: `foundation`, dependency `rust-core` (issue 11390)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 3 complete functions are equal outside relocation fields, and all 24 relocation
  fields resolve equal (callee bodies, allocator imports); not linked. The original key and value types are not known.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

| Function | Start VA | Bytes | Key of the stand-in row | Called (through the GOT) from |
| --- | --- | --- | --- | --- |
| `core::slice::sort::stable::driftsort_main` | 0x4f38750 | 258 | nested fieldless enum (`Outer`) | 0x5154930 (not registered) |
| `core::slice::sort::stable::driftsort_main` | 0x4f40a30 | 258 | fieldless enum (`Six`) | 0x5161e20 (`BTreeMap::from_iter`, registered) |
| `core::slice::sort::stable::driftsort_main` | 0x4f412d0 | 258 | `u64` | 0x516de50 (`BTreeMap::from_iter`, registered) |

Total 774 bytes. They are rustc 1.95.0 `driftsort_main` for 616-byte rows `(K, Flat<Flag, 67>)` sorted by the
`sort_by` closure of `BTreeMap::from_iter`, reached from L1Map promotion. The probe (probe/src/lib.rs) is the layout
file of RE-001-node115-foundation-map-wide with one added case, `CASE008: Outer, Flat<Flag, 67>`, built as one crate
with 2 codegen units and ThinLTO against `src/node115-base`.

## Observations

- `packet.py --check` (offline.log): every byte outside relocation fields is equal; 24 fields resolve equal;
  45 one-bit changes and 3 one-byte shifts of the compiled bodies are rejected. No field was filled from the target.
- The three compiled bodies are byte-identical before relocation; they differ only in their callees. Each callee was
  compared with the target body at the destination: `drift::sort` 0x4f908d0 (2337 bytes, `Outer`), 0x4f60ba0 and
  0x4f5a880 (1811 bytes each), and the drop of the scratch `Vec` (0x4f2de60, 0x4f2e8b0, 194 bytes each, all registered
  earlier by other packets).
- The callers were found (tools/callers.py, offline.log) from the GOT slots 0x64eba40, 0x64ebaf8 and 0x64ebb08 (R_X86_64_RELATIVE addends equal to the
  three starts) and the `call qword [rip+...]` instructions that read them.
- Codegen-unit sweep of the same source (offline.log): only 2 and 4 units give both a 258-byte `driftsort_main` and the
  2337-byte `Outer` `drift::sort`; the packet uses 2.

## Inference and limits

- Keys and values are layout stand-ins: a match fixes the row size, alignment, that the value at offset 8 needs a
  destructor and the comparison shape of the key, not the types or which first-party map owns each row.
  The stand-in value `Flat<Flag, 67>` does not have the target destructor (its drop is 141 bytes in the packet build, the target
  destructor 0x5b20030 is 188 bytes; offline.log, negative 0x4c2f0d0); the `driftsort_main` bodies do not depend on it.
- The code is upstream `core` code and is tagged `rust-core`. No gate changes.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-l1map616-driftsort
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
