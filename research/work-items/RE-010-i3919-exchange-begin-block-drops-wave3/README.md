RE-010-i3919-exchange-begin-block-drops-wave3
=============================================

Status: six exchange drop functions are relocation-qualified against node #115. This is a
partial step toward the exchange identity gate (#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x22fd6f0 | 20 | 12 / 12 | 2 | 0x2300ecf, 0x2beab50, 0x2c8bfef |
| 0x22ff180 | 20 | 12 / 12 | 2 | 0x230265f, 0x2beaaef, 0x2c8db3f |
| 0x2c8bf50 | 210 | 182 / 182 | 7 | 0x2beac5d |
| 0x2300e30 | 210 | 182 / 182 | 7 | 0x231ae83 |
| 0x2c8daa0 | 210 | 182 / 182 | 7 | 0x2bea9cd, 0x2beab82 |
| 0x23025c0 | 210 | 182 / 182 | 7 | 0x231c1c3 |

Total 880 bytes, six new windows in research/byte-windows/fp-exchange.json; none of these
extents overlapped a registered window. Every call site lies in the exchange begin-block body
0x2bdf8f0..0x2beafa1 or in one of these six functions, except 0x231ae83 and 0x231c1c3. Those
lie in 0x231ad80 and 0x231c0c0, and verify.py checks that every direct call to these two comes
from begin-block. Two clean builds agree; where rustc emits the same function in two codegen
units, verify.py requires the copies to be byte-identical. Relocations are bound to their
linked destinations: the large-enum drop 0x2308120, the payload drops 0x22fc050 and 0x22fe480,
the T1/T2 glue, _Unwind_Resume 0x63f0a50, and GOT slots whose RELATIVE values are
_rjem_sdallocx 0x635de30 (window node115-native-w3-tls-0320) and core::panicking::panic_in_cleanup
0x1680cab (window node115-std-1680cab). Every 1-bit flip of the linked bytes and every renamed
source symbol is rejected.

Inferences
----------

- T1 and T2 are 160-byte enums with two variants. The first is a large enum whose u16 tag at +0
  takes values 0..=0x1a1. Its drop is 0x2308120, which code in other
  components also calls (scratch caller scan, not archived here). The second variant uses niche value 0x1a2 and carries a 152-byte
  payload at +8, dropped by 0x22fc050 (T1) or 0x22fe480 (T2).
- 0x2c8bf50/0x2300e30 and 0x2c8daa0/0x23025c0 are drop_in_place::<Vec<T1>> and ::<Vec<T2>>,
  each emitted in two codegen units.
- Reproducing the target needs: the niche variant declared first; a large enum of exactly 160 B,
  so the niche layout beats a separate tag; and stand-in drops that can unwind. In scratch probes
  (not archived) nounwind stand-ins flipped the loop's branch layout, and declaring the large
  variant first flipped the glue's branch.

Unknowns
--------

The real large enum (the 0x2308120 type), the payload types, and what begin-block keeps in these
vectors are not identified. Big, P, Y1 and Y2 in probe/exch/src/lib.rs are stand-ins. The
315-byte callers 0x231ad80 and 0x231c0c0 are not matched.

Relation to RE-007 row requests (inference)
-------------------------------------------

0x231ad80, the caller of 0x2300e30, is the 315-byte collector that RE-007-node115-row-requests
(risk lane) leaves unmatched. On unwind it drops its result vector through 0x2300e30, so T1 is
most likely that packet's 0xa0-byte Outcome, and the u16 tag at +0 is the reply tag that its
guards compare with 0x1a2. The drop glue says more than that packet's source: when the tag
is 0x1a2 it still drops a payload at +8 (0x22fc050). So the reply's niche variant (Ok) carries a
value with drop glue, and Reply is not Result<(), Error> as that source states. This packet does
not change RE-007; attribution here follows the begin-block caller chain only.

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-begin-block-drops-wave3/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
