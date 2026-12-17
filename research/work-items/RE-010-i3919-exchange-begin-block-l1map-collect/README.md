RE-010-i3919-exchange-begin-block-l1map-collect
===============================================

Status: one exchange begin-block function, the L1Map collect at 0x2cfc3e0, is
relocation-qualified against node #115. This is a partial step toward the exchange identity gate
(#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Claimed |
| --- | ---: | ---: | ---: | --- | --- |
| 0x2cfc3e0 | 354 | 322 / 322 | 8 | 0x2be37dc (begin-block 0x2bdf8f0) | yes, new exchange window |
| 0x2318720 | 312 | 312 / 312 | 0 | 0x2cfb4d8, 0x2cfc448, 0x2db00be, 0x2dd282a | no (control) |

One new window, 354 bytes, in research/byte-windows/fp-exchange.json; its extent overlapped no
registered window (overlaps.py printed nothing). Two clean builds agree. The eight relocations of
0x2cfc3e0 are bound to their linked destinations: the Vec collect 0x237b1c0, the dedup 0x2318720,
BTreeMap::from_iter 0x23b2d10, VecDeque::shrink_to 0x24ce380, insertion_sort_shift_left 0x26c6ef0,
_Unwind_Resume 0x63f0a50 and GOT slots whose RELATIVE values are driftsort_main 0x36ef330 and
_rjem_sdallocx 0x635de30 (the foundation windows are named in bindings.json). Every 1-bit flip of
the linked bytes and every renamed source symbol is rejected.

The dedup 0x2318720 is rebuilt byte for byte, but three of its four call sites are in functions
that are not attributed to exchange, so it is recorded only under unclaimed_controls in
bindings.json and is not registered here.

Inferences
----------

- 0x2cfc3e0 is `impl FromIterator<(K, V)> for L1Map<K, V>` with a 20-byte key compared by memcmp
  and 32-byte rows: collect into a Vec, `sort_by` key, `dedup_by` that swaps on equal keys (the last
  value wins, like BTreeMap::from_iter), then the foundation's `from_sorted_unique` shape
  (Large BTreeMap above 64 rows, else a VecDeque with shrink_to_fit). The probe's base crate holds
  this as `base::l1x`, a stand-in for src/node115-base/src/l1_map.rs, which has no FromIterator yet.
- driftsort_main is reached through the GOT, so another crate instantiates the same sort. The probe
  gets this by placing the impl in the upstream crate and instantiating it there once
  (`upstream_rows`); the I-independent helper `from_rows` keeps the sort closure type shared. This
  is the mechanism described in RE-008-node115-lifecycle-btreemap-from-vecdeque.
- The begin-block call site builds the 80-byte iterator from an L1Map iterator plus a captured
  reference (a map over another L1Map). 0x2cfb470 (354 bytes, another caller of the dedup) is
  probably the same collect for a different iterator; not examined here.

Unknowns
--------

The real key and value types (only the 20-byte key and 32-byte row are fixed), the iterator and
its closure, and the Vec collect 0x237b1c0 (not matched; no measurement here).

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-l1map-collect/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
