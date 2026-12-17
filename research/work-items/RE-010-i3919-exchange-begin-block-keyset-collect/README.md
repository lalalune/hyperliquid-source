RE-010-i3919-exchange-begin-block-keyset-collect
================================================

Status: three begin-block functions are relocation-qualified against node #115: two exchange
functions (869 B) and one std sort instantiation (114 B, dependency rust-core). This is a
partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x22c06b0 | 568 | 528 / 528 | 10 | 0x2be0c2b (begin-block 0x2bdf8f0) |
| 0x294c650 | 301 | 297 / 297 | 1 | 0x22c06fa, 0x22c07c6 (both in 0x22c06b0) |
| 0x26d2df0 | 114 | 114 / 114 | 0 | 0x22c0885 (in 0x22c06b0) |

Total 983 bytes, three windows. 0x22c06b0 and 0x294c650 (869 B) sit in research/byte-windows/fp-exchange.json
as exchange reconstruction. 0x26d2df0 (114 B) is core::slice::sort::shared::smallsort::insertion_sort_shift_left
for &u64, compiled from std by the probe; it sits in research/byte-windows/dep-rust-core-02.json with
dependency rust-core (std sort instantiation reached from exchange, not first-party credit; retagged after the
2026-12-17 audit). No extent
overlapped a registered window (overlaps.py printed nothing). Two clean builds agree. Relocations
are bound to their linked destinations: 0x294c650, the RawVec grow 0x231e050, the btree bulk build
0x243c5e0, the insertion sort 0x26d2df0 (rebuilt here), btree Iter::next 0x2388170, _Unwind_Resume 0x63f0a50 and
GOT slots whose RELATIVE values are _rjem_malloc 0x6355830, alloc::raw_vec::handle_error 0x141e264,
driftsort_main 0x4f3a3e0 and _rjem_sdallocx 0x635de30. The registered callee windows are named in
bindings.json. Every 1-bit flip of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- 0x22c06b0 is `BTreeSet<&K>::from_iter` for an iterator over the keys of an L1Map with 16-byte
  rows (the foundation lane's src/node115-base/src/l1_map.rs, included verbatim), filtered by a captured
  mode byte: when the mode is 2, keys 125 and 135 are dropped. The probe writes this as
  `m.iter().map(|(k, _)| k).filter(|k| *mode != 2 || (**k != 125 && **k != 135)).collect()` with u64
  key and value stand-ins.
- 0x294c650 is the filter's find, compiled as Map::try_fold over the L1Map iterator: tag 2 walks
  the two VecDeque slices, any other tag calls btree Iter::next.
- 0x26d2df0 is the std insertion_sort_shift_left for the collected references, byte for byte (dependency code).
- driftsort_main for `&u64` is reached through the GOT, so another crate instantiates the same sort.
  The probe's base crate does this with `upstream_ref_set`, the mechanism described in
  RE-008-node115-lifecycle-btreemap-from-vecdeque.
- The probe is built with codegen-units = 6, chosen by trial so that the Vec collect and
  BTreeSet::from_iter share a codegen unit, as they evidently did in the original, much larger
  crate. This is a probe build setting, not a claim about the original build flags; builds with
  other unit counts were not archived and nothing is claimed about them.

Unknowns
--------

The real key and value types, what the mode byte is, the meaning of keys 125 and 135, and what
begin-block does with the set.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-keyset-collect/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
