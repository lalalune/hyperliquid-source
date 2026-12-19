# RE-001 #3923 — ABCI leaf method forwarders, second cohort

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only. ABCI allocation (part abci-p01). No gate request.

## Evidence

RE-001-node115-abci-leaf-forwarders compared 34 six-byte forwarders taken
from one ledger interval. census.py here scans every .text FDE of exactly six
bytes whose instruction is FF 25 disp32 and whose GOT slot holds an
R_X86_64_RELATIVE value equal to one of 15 compiled leaf destinations
(writers in RE-001-node115-abci-buffered-leaves, constructors in
RE-001-node115-abci-leaf-constructors; both child comparisons are replayed).
It finds 111 such forwarders: the first packet 34 and 77 others. offline.log
lists all 77 with their bounds and destinations.

| Role (leaves.rs writer) | Forwarders | Destination VAs |
| --- | ---: | --- |
| fresh leaf constructor | 46 | 14196d0 (13), 1419a60 (1), 141a020 (32) |
| wide (u64) | 15 | 14199b0 (13), 141b3c0 (2) |
| fixed20 | 4 | 141b9b0 |
| real (f64 bits) | 3 | 1419900 |
| fixed32 | 3 | 141b530 (1), 141bb50 (2) |
| word (u32) | 2 | 1419c90, 141b470 |
| byte, fixed16, date, packed_time | 1 each | 141b700, 141ba80, 141bdb0, 141b1e0 |

Incoming references: 370 RELATIVE method slots in 245 distinct .data.rel.ro
descriptors (visit at +24 for writers, fresh at +32 for constructors), 11 .got
entries that code loads RIP-relative (the loading sites are in census.json),
and 8 direct call sites (0x57ba3e0 and 0x57ba3f0 are called from the side
visitor near 0x5106b09). Every forwarder has at least one such user. For a
writer forwarder each descriptor size and alignment word pair equals the
layout of the writer argument type (u8 1/1, u32 4/4, u64 and f64 8/8,
NaiveDate 4/4, [u8; N] N/1). Fresh forwarders are shared by receivers of many
layouts (8/8, 24/8, 20/1, 32/1, 32/8, 4/4, 0/1, 1/1, 64/1), so the layout does
not type their receiver.

forward.rs is the first packet model plus real (f64) and date (NaiveDate)
receivers; it builds with the first packet writers.rs and constructor.rs.
Every compiled method is six bytes: FF 25 and one R_X86_64_GOTPCREL field
(addend -4). Each node forwarder is compared with the compiled method of its
role (the fresh method of the u64 table for constructor forwarders; all fresh
methods are the same bytes): two opcode bytes equal, the displacement masked
as a relocation, CFI equal and no LSDA. Bit flips in the opcode fail; flips in
the displacement pass the mask but move the GOT slot, so the slot check
rejects them. Two independent builds give the same forward.o.

Relocation fields: the four displacement bytes are not compared as raw bytes
(raw equality is 156 of 462 bytes, 154 stable bytes equal); the destination of
each field is checked against the GOT slot and the RELATIVE value read from
#115.

## Owner

owners.tsv.gz lists 41 of these as component:abci leads, one as
component:action-wire lead and 35 as unknown. All 77 forward into the ABCI
state-root leaf writers and constructors, so they are registered as abci, like
the first cohort.

## Not shown

The receiver types are not identified beyond the descriptor size and
alignment words. Which ABCI structure field each descriptor serves is not
established here.

## Replay

    bash research/work-items/RE-001-node115-abci-leaf-forwarders-2/build.sh work/lf2-a
    bash research/work-items/RE-001-node115-abci-leaf-forwarders-2/build.sh work/lf2-b
    python3 research/work-items/RE-001-node115-abci-leaf-forwarders-2/census.py work/lf2-a work/lf2-b
    python3 research/work-items/RE-001-node115-abci-leaf-forwarders-2/register.py
