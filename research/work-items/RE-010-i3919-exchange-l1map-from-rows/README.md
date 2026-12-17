RE-010-i3919-exchange-l1map-from-rows
=====================================

Status: one exchange function, the L1Map row builder at 0x4dc00f0, is relocation-qualified against
node #115. This is a partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Claimed |
| --- | ---: | ---: | ---: | --- | --- |
| 0x4dc00f0 | 272 | 236 / 236 | 9 | 0x50fab99 (exchange 0x50fab20), 0x50fb7f9 (exchange 0x50fb780) | yes, new exchange window |

One new window, 272 bytes, in research/byte-windows/fp-exchange.json. Its extent was not registered
before; tools/byte_window_overlaps.py printed nothing after registration (logged in offline.log).
The two std callees, Vec::dedup_by 0x5b2e5b0 (384 bytes, 376 / 376 outside 2 relocations) and
BTreeMap::from_iter 0x5153700 (376 bytes, 340 / 340 outside 9 relocations), rebuild from the same
probe with every relocation bound (offline.log, unclaimed_controls in bindings.json). Both extents
are already registered by other packets (RE-010-i3919-exchange-dedup-s22-wave5 and the foundation
window node115-alt-l1map-library-5153700), so they add no window here.

Two clean builds agree. The nine relocations are bound to their linked destinations: Vec::dedup_by
0x5b2e5b0, BTreeMap::from_iter 0x5153700, VecDeque::shrink_to 0x580a260, insertion_sort_shift_left
0x53e5c30, drop_in_place of the VecDeque 0x4dee250 and of the Vec 0x4debfc0, _Unwind_Resume
0x63f0a50 (twice), and a GOT slot whose RELATIVE value is driftsort_main 0x4f44320. The registered
callee windows are named in bindings.json. Every 1-bit flip of the linked bytes and every renamed
source symbol is rejected.

Inferences
----------

- 0x4dc00f0 is the L1Map from_rows step (stable sort by key, dedup that swaps on equal keys so the
  last value wins, then Large(BTreeMap) above 64 rows or a shrunk Small(VecDeque)) for 40-byte rows:
  a u64 key and a 32-byte value. The dedup 0x5b2e5b0 frees a byte buffer whose capacity is at row
  +0x10 and pointer at row +0x18, so the value holds an owned byte buffer after an 8-byte field;
  (u64, String) is a layout stand-in.
- The target does not return the sret pointer in rax, unlike an exported Rust function. The probe
  reproduces this with a private, non-generic inline(never) wrapper in the exchange crate
  (internal linkage lets LLVM drop the unused return value). A shared-generic copy of from_rows in
  the base crate came out 269 bytes with a merged epilogue and an extra mov rax, rbx; an
  out-pointer (MaybeUninit) variant was worse. Those were scratch builds and are not logged here.
- driftsort_main is reached through the GOT because the base crate instantiates the same sort once
  (upstream_rows), as in RE-010-i3919-exchange-begin-block-l1map-collect.

Unknowns
--------

The real key and value types (only the u64 key and the 32-byte value layout are fixed), the two
callers purpose.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-l1map-from-rows/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
