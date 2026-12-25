RE-001-node115-p05-reply-niche-drops
====================================

Status: six node #115 drop-glue functions (212 bytes) are relocation-qualified matches: every byte
outside the twelve call-displacement fields is equal to #115. Partial work for rust-core part 05
(issue #11390); it closes no gate.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
---------------------------------------------------

| FDE | Bytes | Equal outside relocations | Shape | Payload drop | Large-enum drop | Component (owner rule) |
| --- | ---: | ---: | --- | --- | --- | --- |
| 0x2c92f40 | 32 | 24 / 24 | OA | 0x2c89630 | 0x2c94f00 | exchange (callers) |
| 0x562da70 | 32 | 24 / 24 | OA | 0x5625690 | 0x5630000 | risk (registered caller windows) |
| 0x2c91f80 | 37 | 29 / 29 | WA | 0x2c85af0 | 0x2c94f00 | exchange (callers) |
| 0x2c92600 | 37 | 29 / 29 | WA | 0x2c89630 | 0x2c94f00 | exchange (callers) |
| 0x562c7f0 | 37 | 29 / 29 | WA | 0x5622a70 | 0x5630000 | dex-registry (callers) |
| 0x562d170 | 37 | 29 / 29 | WA | 0x5625690 | 0x5630000 | dex-registry (callers) |

The probe is built twice (`verify.py --build`) and both builds give the same bodies. Each relocation is
a PLT32 jmp whose #115 destination is pinned per function; every 1-bit flip of the linked bytes and
every renamed source symbol is rejected. Without flags, verify.py rechecks the archived bodies
(rebuilt.hex, bindings.json) against #115 without building. The six windows are new in
research/byte-windows/rust-core-p05-reply-niche-drops.json; none of the extents was registered
before (overlaps.py printed nothing).

Inferences
----------

- The inner type is the 160-byte enum T2 of RE-010-i3919-exchange-begin-block-drops-wave3: a large
  enum with u16 tag 0..=0x1a1 at +0, or niche value 0x1a2 with a 152-byte payload at +8. The large
  enum drops 0x2c94f00 and 0x5630000 are registered exact copies of the shared Error drop 0x42320d0,
  so T2 is most likely a Result-like reply whose error side is that Error.
- OA has two variants, the T2-carrying one declared first and a unit variant (niche 0x1a3) second,
  as in Poll<T2>. Option<T2> (unit variant first) gives the same instructions in a different block
  order (scratch builds, not archived), so the target is not Option<T2>.
- WA has a 16-byte tag at +0 (zero selects T2 at +0x10, anything else a large enum at +0x10). rustc
  widens the tag to 16 bytes only when the first field of every variant is 16-byte aligned; the probe
  uses a zero-sized align(16) marker for that. A plain u8 tag, a NonZeroU128 niche and u128 data
  fields all gave other code in scratch builds (not archived).
- Callers: 0x2c92f40 from 0x2c325f9 and 0x2c74e29 (spot clearinghouse reply hook 0x2c74c60); 0x562da70
  from the spot placement planning windows 0x5af0760, 0x5af0be0, 0x5af1060, 0x5af14e0 (component risk)
  and from 0x5574675, 0x5575015 (unregistered). The function-owners table gives exchange for 0x2c92f40,
  0x2c91f80, 0x2c92600, dex-registry for 0x562c7f0 and 0x562d170, and no owner for 0x562da70.

Unknowns
--------

The real wrapper types (OA, WA), the payload types and the large enum are not identified; Big, P, Y2,
T2, OA, WA and Z16 in probe/exch/src/lib.rs are layout-equivalent stand-ins. The component of 0x562da70
is inferred from its registered callers only.

Reproduce
---------

    python3 research/work-items/RE-001-node115-p05-reply-niche-drops/verify.py --build
    python3 -m unittest tests/test_node115_p05_reply_niche_drops.py
