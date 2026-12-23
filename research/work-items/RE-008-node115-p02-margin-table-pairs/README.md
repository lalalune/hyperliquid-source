# RE-008 · (MarginTableId, MarginTable) pair readers (node #115)

- Component: `foundation`, dependency `vendored-crates` (serde_core 1.0.229 `TupleVisitor` and rmp_serde 1.3.0 `any_inner` generics)
- Issue: #11389 (vendored-crates part p02)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; the types are the harness's stand-ins
- The binary was read as data and never executed.

## Result

Three `rmp_serde` `any_inner` bodies that read one `(MarginTableId, MarginTable)` row of the `marginTableIdToMarginTable`
map equal a build of the unchanged harness of [RE-001-node115-bytes-visit-seq-perpmeta](../RE-001-node115-bytes-visit-seq-perpmeta/)
with 64 codegen units, outside relocation fields; the census operand check resolves every call and data field to the same place.

| Function | #115 starts | Bytes each |
| --- | --- | ---: |
| `rmp_serde::Deserializer<ReadRefReader<[u8]>>::any_inner::<TupleVisitor<MarginTableId, MarginTable>>` | 0x18ca3e0, 0x3061760, 0x49c3770 | 2,831 |

8,493 bytes, 8,048 raw-equal ([offline.log](offline.log)). New windows. They were allocated to other part lists and are
registered here because the same build reproduces them.

The same build also gives the three 384-byte callees
`TupleVisitor<MarginTableId, MarginTable>::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>`
(0x18245a0, 0x2fa8920, 0x47f5e60). They are not credited here: RE-008-node115-container-instances registered them first, with
the same compiled body (SHA-256 70825454...). That packet labels the value `SubAccount`; the 384-byte body does not decide the
value type, but the value field of #115 calls `<MarginTable as Deserialize>::deserialize::<U8Deserializer<..>>` (0x4d72080, see
below), so this packet keeps `MarginTable`.

## Observations

* Each 384-byte `visit_seq` is called only from one of the three `any_inner` bodies (the msgpack bin branch). The
  `any_inner` bodies are called from `L1Map` row visitors at `0x27ce080`, `0x377d350` (registered by other packets under
  stand-in row types) and `0x59b7a30` (not registered).
* #115 reads the key through an out-of-line `<MarginTableId as Deserialize>::deserialize::<U8Deserializer<..>>`
  (`0x5aecff0`, three callers, already registered) and the value through the out-of-line
  `<MarginTable as Deserialize>::deserialize::<U8Deserializer<..>>` (`0x4d72080`, already registered by
  RE-007-i3916-margin-table-u8-reject).
* The same source at 2 codegen units inlines the key reader and gives a 481-byte `visit_seq` (control in the log); 16 and
  64 units keep it out of line, as in #115, and give the 384-byte body. The `any_inner` body has the same size (2,831 bytes)
  in all three builds. The unit count is a build device that reproduces the placement; it is not a claim about how #115 was
  built.

## Inferences and unknowns

* `MarginTableId` is a derived newtype of `NonZeroU32` and `MarginTable` is read through `MarginTableSerde` in the
  harness, as in src/node115-risk-margin-table-serde. The bytes fix the layout (a 4-byte key; the value layout of the harness `MarginTable`) and the
  out-of-line readers, not the names.
* Unwind tables are left to the bulk run (tools/unwind_compare_115.py).

## Reproduce

rustc 1.95.0, ThinLTO, opt-level 3; dependencies locked in the harness's `Cargo.lock`.

```sh
bash research/work-items/RE-001-node115-bytes-visit-seq-perpmeta/build.sh $TMPDIR/mt 64
python3 research/work-items/RE-008-node115-p02-margin-table-pairs/census.py --verify --rebuild $TMPDIR/mt/build/x86_64-unknown-linux-gnu/release/deps
python3 tools/run_tests.py --only tests/test_p02_margin_table_pairs_115.py
```
