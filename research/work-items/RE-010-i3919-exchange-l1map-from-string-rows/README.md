RE-010-i3919-exchange-l1map-from-string-rows
============================================

Status: partial step toward the exchange identity gate (#3919); it does not close it. One exchange
function, the String-keyed L1Map row builder at 0x4dbf670, and its std dedup callee 0x5b2cd40
(dependency rust-alloc) are relocation-qualified against node #115.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x4dbf670 | 271 | 235 / 235 | 9 | 0x50fa599 (FDE 0x50fa520), 0x50fa899 (FDE 0x50fa820) | new, fp-exchange.json, first-party |
| 0x5b2cd40 | 438 | 422 / 422 | 4 | 0x4dbf69c (in 0x4dbf670) | new, dep-rust-alloc-02.json, dependency rust-alloc |

Both extents were unregistered before this packet; tools/byte_window_overlaps.py printed nothing after
registration (offline.log). First-party credit: 271 bytes. The 438 dedup bytes are std code and carry
the rust-alloc dependency tag, so they count in node totals only.

Two clean builds agree. The relocations are bound to their linked destinations: Vec::dedup_by
0x5b2cd40, BTreeMap::from_iter 0x515dc90, VecDeque::shrink_to 0x5804820, insertion_sort_shift_left
0x53e7100, driftsort_main 0x4f3c480 (GOT slot, RELATIVE value), drop_in_place of the VecDeque
0x4de8050 and of the Vec 0x4dfd0b0, _Unwind_Resume 0x63f0a50 (twice); in the dedup, bcmp (GLOB_DAT
GOT slot, dynamic symbol bcmp, twice) and _rjem_sdallocx 0x635de30 (twice). Every 1-bit flip of the
linked bytes and every renamed source symbol is rejected.

Inferences
----------

- 0x4dbf670 is the same L1Map from_rows step as 0x4dc00f0 (RE-010-i3919-exchange-l1map-from-rows),
  instantiated for 32-byte rows. The dedup compares the key by length and bcmp and frees the earlier
  row buffer (capacity at +0, pointer at +8), so the key is a String (or a type with the same layout
  and byte equality) and the 8-byte value has no drop; u64 is a layout stand-in for the value.
- Attribution to exchange: both callers are unregistered 766-byte FDEs at 0x50fa520 and 0x50fa820.
  They sit next to, and have the same size as, the registered exchange windows 0x50fab20 and
  0x50fb780 (Result<SmallMap, _>::from_iter, RE-010-i3919-exchange-smallmap-from-iter-wave3), which
  call the u64-keyed builder 0x4dc00f0. verify.py checks the caller FDE extents and that any window
  overlapping them belongs to exchange. The callers themselves are not matched here.
- As for 0x4dc00f0, the target does not return the sret pointer in rax; a private non-generic
  inline(never) wrapper reproduces this, and driftsort_main is reached through the GOT because the
  base crate instantiates the same sort once (upstream_rows).

Unknowns
--------

The real value type (only its 8-byte, drop-free layout is fixed), the key type beyond its String
layout, and what the two callers build.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-l1map-from-string-rows/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k string_rows
