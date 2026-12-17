RE-010-i3919-exchange-begin-block-drops-wave5
=============================================

Status: one exchange drop function is relocation-qualified against node #115. This is a
partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site |
| --- | ---: | ---: | ---: | --- |
| 0x2c8e550 | 227 | 195 / 195 | 8 | 0x2bead5d (begin-block 0x2bdf8f0) |

One new window in research/byte-windows/fp-exchange.json; the extent did not overlap a
registered window. Two clean builds agree. Relocations are bound to their linked destinations:
the btree_map::IntoIter drop 0x2483430 (registered foundation window node115-rsc-2483430), the
slice drop 0x24abed0 (three sites, not registered), _Unwind_Resume 0x63f0a50, and GOT slots
whose RELATIVE values are _rjem_sdallocx 0x635de30 and core::panicking::panic_in_cleanup
0x1680cab. Every 1-bit flip of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- 0x2c8e550 is drop_in_place of the into-iterator of a small map from u64 to the prune Store
  (RE-010-i3919-exchange-prune-retain-callees): btree_map::IntoIter<u64, Store>, or, at u32
  tag 2, vec_deque::IntoIter<(u64, Store)>. The 40-byte entries and the slice drop 0x24abed0
  (which frees a Store's VecDeque buffer as cap * 32 or walks its BTreeMap) fit that type.
- The probe keeps the prune hook and its callees. In scratch probes without them, rustc did not
  inline VecDeque's Drop into this function (not archived).

Unknowns
--------

The slice drop 0x24abed0 is not matched. The probe inlines the BTreeMap dying_next into it
(scratch probe, not archived), while the target calls dying_next 0x2445350 out of line. The key type (8 bytes, no drop)
and the map's role in begin-block are unknown.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-drops-wave5/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
