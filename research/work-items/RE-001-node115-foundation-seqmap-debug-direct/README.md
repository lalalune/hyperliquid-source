# RE-001 3906: direct SeqMap Debug at 0x2b47620 and 0x4ecf2c0 (2 x 132 B)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only; the captured binary is never run. The probe is compiled, never run.
Extends RE-001-node115-seqmap-debug (same probe, same verify.py, same link model) with one more instance.

## Result

Two complete functions (264 bytes, one distinct body) equal a rustc 1.95.0 rebuild outside the 14
relocation fields rustc records (208 compared bytes). verify.py flips each compared byte and shifts each
window by one byte; all 208 flips and 2 shifts are rejected. Relocation destinations are decoded from
115, not linked. offline.log holds the runs.

| 115 window | Bytes | Entry row | from_iter called | Map formatter called | Debug vtable slot |
| --- | --- | --- | --- | --- | --- |
| 0x2b47620-0x2b476a4 | 132 | 32 B, u64 key after the value | 0x2cfc0f0 | 0x2e365f0 | 0x643b660 |
| 0x4ecf2c0-0x4ecf344 | 132 | second copy | 0x4d55660 | 0x4e03ec0 | 0x649ce88 |

## Observations

- Same body as the five registered <&SeqMap as Debug>::fmt windows minus the first load: these read the
  entry pointer at +8 and length at +0x10 of the map itself (rdi), not through a reference. They are
  <SeqMap as Debug>::fmt, reached through a Debug vtable.
- No direct caller. RELATIVE relocations put 0x2b47620 at 0x643b660 and 0x4ecf2c0 at 0x649ce88, the fmt
  slots of the vtables 0x643b648 and 0x649ce70. Those are loaded at 0x2772605 and 0x4d99fe5 inside the
  registered orderbook formatters 0x27725c0 and 0x4d99fa0 (&&UserCloidTracker::fmt), next to the
  <&SeqMap> vtables 0x643b640/0x643b680 and 0x649ce68/0x649cea8 the earlier packet found. A derived Debug
  passes its last field as &&field and the others as &field, which fits one direct and one reference
  instance per struct.
- from_iter 0x2cfc0f0 is registered (RE-001-node115-base-l1map-from-iter) with the representative row
  KeyLast<3, u64>; this probe uses the same row type. The cleanup pad callee (L1Map drop glue,
  0x2a93630 and its copy) is equal in records.json; from_iter, the map formatter and BTreeMap Drop are
  representative bodies (callee_equal false).

## Inference

- Attributed to foundation with the other SeqMap and L1Map windows; the generic code is first-party
  (base/src/l1_map), the instantiating struct is orderbook.

## Not established

- The real key and value types; KeyLast<3, u64> is a layout representative.

## Reproduce

    python3 research/work-items/RE-001-node115-foundation-seqmap-debug-direct/verify.py
    python3 research/work-items/RE-001-node115-foundation-seqmap-debug-direct/verify.py --static

Requires rustc 1.95.0 for the rebuild; --static needs only Python.
