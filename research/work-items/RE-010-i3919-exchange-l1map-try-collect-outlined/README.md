RE-010-i3919-exchange-l1map-try-collect-outlined
================================================

Status: partial; this does not close the exchange identity gate (#3919). One core::iter::adapters::try_process
instantiation, 0x27854b0 (750 bytes), is relocation-qualified against node #115 and registered
with a rust-core dependency tag, so it adds no first-party credit.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x27854b0 | 750 | 710 / 710 | 10 | 0x28d2835 (in FDE 0x28cd7a0, 45860 B) | new, dep-rust-core-02.json, dependency rust-core |

The extent was unregistered before this packet. tools/byte_window_overlaps.py printed nothing after
registration (offline.log). Two clean builds agree. The relocations are bound to their linked
destinations: L1Map::from_iter 0x2cfcf00 (unregistered), _rjem_sdallocx through the GOT (4 slots),
btree IntoIter::dying_next 0x2441910 (twice), the drop of the error residual 0x277e390,
_Unwind_Resume, and panic_in_cleanup through the GOT (0x1680cab). verify.py rejects every 1-bit
flip of the linked bytes and every renamed source symbol.

Inferences
----------

- This collects an iterator of Result items into Result of an L1Map keyed by String, like 0x50fa520
  and 0x50fa820 (RE-010-i3919-exchange-l1map-try-collect). The difference is that L1Map::from_iter is
  not inlined here. 0x27854b0 sits next to the exchange window 0x2784fc0 and has the same size; that
  window is the u64-keyed counterpart, which calls 0x2cfb5e0.
- E is the same 0x70-byte error layout (u16 tag, Ok niche 0x1a2). The probe uses a 418-variant stand-in.
- Probe devices: L1Map::from_iter is inline(never) so that it stays out of try_process, and from_rows
  is a plain generic. Only the row sort is instantiated in the base crate, so driftsort_main is
  reached through the GOT.

Unknowns
--------

Component ownership of the caller is unresolved. 0x28cd7a0 is an unregistered 45860-byte function
in the same family as the callers of 0x50fa520 and 0x50fa820.

The callee 0x2cfcf00 (L1Map::from_iter, 337 bytes) is not matched. The probe from_iter has the
same length and differs only in relocations and in the order of its two landing pads: the target
places the Vec drop pad before the VecDeque drop pad, and the probe does the reverse. The parked
sibling 0x2cfb5e0 shows the same pattern. Neither MIR-inlining settings nor branch order changed
this in scratch builds, which are not logged here and support no claim.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-l1map-try-collect-outlined/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k outlined
