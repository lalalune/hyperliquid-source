# Order-book serde types (`slab::Entry`, `Levels`) on node 115

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component and issue: `orderbook`, 3915
- Question: which types and writers produce the six repeated serializer shapes at 0x2404b10, 0x24048e0, 0x24050c0, 0x23f91c0, 0x23f89e0 and 0x23f8c10?

## Observations

- 34 first-party functions (18,970 bytes) match the rebuild outside relocation fields; 17,873 bytes are raw-equal.
- Three `serde_json` functions (2,736 bytes, 2,551 raw-equal) match as well. They carry the `dependency` tag: they are the outlined `serialize_newtype_variant` for the variant named `v`.
- `slab::Entry` is written as a one-entry map with key `v` (a `usize`) or `o` (the order). The tag is a `u32` at offset 0, and the value 2 selects `v`.
- `Levels` is written as a struct with the single field `levels`. Its map is a `VecDeque` of 136-byte pairs, or a `BTreeMap` when the first word is `i64::MIN`.
- Each type has three writers: pretty JSON, rmp into an owned `Vec<u8>`, and rmp through `rmp_serde::to_vec_named`.
- Declaring `o` before `v` gives 310 bytes instead of 307 for the `to_vec_named` writer (logged). The order `v`, `o` matches, and is also the order of the two names in `.rodata`.
- Every referenced name (`v`, `o`, `levels`) is compared with the compiled constant, not only located.

## Inferences

- `Entry`, `Levels` and the variant names `Occupied` and `Vacant` are our names. `.rodata` next to the keys holds `struct Slab` and `enum Entry`.
- The payload of `v` is read as the next free slot. These functions only show that it is an integer.
- `codegen-units = 32` is a setting that reproduces how the rmp helpers were inlined. With the default 16 the build finds no match for 0x24048e0 (logged). This says nothing about the original setting.

## Not established

- The 272-byte order, the 8-byte key and the 128-byte level are opaque stand-ins (`OrderA`, `OrderB`, `PriorityKey`, `Level`). Their serializers are not reconstructed here.
- 50 of the 258 calls reach a callee that this build does not reproduce. `offline.log` lists the 31 functions. They are the stand-ins above, `collect_map` over them, and rmp helpers that were inlined differently.
- 0x5184090 and 0x5184170 have the same code as the compact JSON instance of `Levels`, but write a field named `status`. They are not copies of this type and are not registered.
- The operands are compared by destination. No linked image was built, and no acceptance gate changes.

## Reproduce

```sh
python3 research/work-items/RE-006-node115-orderbook-serde-types/verify.py --rebuild --self-test
python3 tools/run_tests.py --only test_orderbook_serde_types_115.py
```
