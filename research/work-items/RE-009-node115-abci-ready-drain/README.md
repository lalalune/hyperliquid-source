# RE-009 #3923 · Live ABCI timer scans and ready vectors

Component abci, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 4a9d2d9ef5. Which rows survive the last two drains in the
[round producer](../RE-009-node115-abci-round-return/README.md)?

## Observations

ELF VAs throughout. At 0x2c7435e..0x2c743d9 in the 11,193-byte FDE
starting at 0x2c71eb0 the two calls use tracker offsets 0x3d98 and
0x3e50, a 12-byte copy from +0x60 and a shared pointer at +0x3f08.
The first result goes to rsp+0x110 and the second to rsp+0x30.
The stores at 0x2c7449d..0x2c744c7 transfer these descriptors to
return offsets 24 and 48 respectively. [compiled.json](compiled.json)
includes raw caller anchors and all object comparisons.

| Call | Drain | Scan | Ring | Ring predicate | Tree step | Both query | Vec cleanup |
|---|---|---|---|---|---|---|---|
| 0x2c7439e | 0x275fe30 | 0x2dcdfa0 | 0x24c1690 | 0x24a8510 | 0x239c8a0 | 0x28ae260 | 0x2778520 |
| 0x2c743d4 | 0x2760030 | 0x2dce720 | 0x24c3a60 | 0x24a7ef0 | 0x239b320 | 0x28ae690 | 0x2779b90 |

The [schema note](../RE-009-node115-db-hub-routing-and-abci-schema/README.md)
interprets the subtraction at 0x276004e as a height cutoff.
The scan and caller together support a different interpretation.
The load at 0x2760048 reads tracker +0x78, exactly pending map +24.
Both map representations keep length there. The same word is compared
with 32 after traversal. At drain +0x28 and +0x2d the budget and a
separate zero count go into two stack slots. The final two context
pointers address count then budget. At 0x24a8930 and 0x24a8310 the
ring callbacks load these pointers, compare the count unsigned against
the budget and increment only below it. The inferred budget is zero
for 999 and 1000 initial entries and one for 1001. A tree with 31
survivors demotes to a ring. At 32 it remains a tree. The two scans
use the same 0x2368160 collector, 0x2447f90 iterator and 0x231e050
reserve helper. This agrees with the [replay model](../RE-009-abci-replay-pending/README.md).

After the scan, each drain takes the ready Vec at +0x48 and installs
(0,8,0). Zero length returns immediately. Both the prefix walk and
the compaction loop read the word at row +0x20. Zero drops the whole
104-byte row through 0x22fc4b0. Nonzero preserves it in order. In
the [two-map layout](../RE-009-node115-abci-round-map-cleanup/README.md)
this is the first map's length. The live path drops at row base.
On unwind it moves the unvisited suffix via memmove slot 0x64df568,
updates length and calls the corresponding vector cleanup.

## Implementation and comparison

[probe.rs](probe.rs) combines the MIT replay scan and round map models
with src/node115-base/src/l1_map.rs and the round outcome allocator.
The predicate is an opaque Rust boundary. The 20-byte keys, 72-byte
values, timestamp type, history, registry and unused fields are layout
representatives. The two query identities are observations about edges.
Their semantics and the full timer decisions remain open.

| Full FDE and STT_FUNC | Count | Raw per body | Equal outside RELA | LSDA bytes |
|---|---:|---:|---:|---:|
| Live drain | 2 | 477/503 | 475/475 | 44 |
| Pending scan | 2 | 939/967 | 939/939 | 32 |
| Vector cleanup | 2 | 148/172 | 148/148 | 28 |
| Ring loop | 2 | 464/484 | 464/464 | none |
| Collector | 1 | 590/641 | 585/585 | 64 |
| Reserve | 1 | 130/142 | 130/130 | none |
| Row drop | 1 | 224/248 | 220/220 | 32 |
| Tree iterator | 1 | 906/938 | 906/906 | 20 |

Twelve distinct FDEs, 6,221 bytes, zero raw-equal, twelve qualified
across two profiles. Eight CGUs give the first six lines together.
The called row destructor is 264 bytes there and the iterator matches
only 140/906 unmasked bytes. Three CGUs give the last two lines plus
the same collector, with a 212-byte drain. Both failures are preserved.
The second profile uses the addressable row specialization, distinct
from its promoted copy. No single-build closure claim.

The verifier compares both builds per profile, checks only four-byte
PC32, PLT32 and GOTPCREL fields with addend -4, and requires equality
after placement. It checks the compiler strings, source locations,
dynamic slots, unwind PLT, CFI excluding trailing zero padding and
the listed LSDAs. Complete CIE and personality equivalence, downstream
helpers and the surrounding ELF remain open. No vtable identified in
these windows. The census finds exactly two drains among 36 equal-size
FDEs. Crossing the scan or cleanup edge fails placement. Register just
0x275fe30 with its untouched object body in body.bin. The second drain
has different destinations. No helper credit or gate change.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e, LLVM 22.1.2). [offline.log](offline.log) records the flags
and results. The verifier compiles temporary copies under work/ without
linking or running them. No external crate dependencies. Subtracting
999 changes byte 32, testing the second map produces 507 bytes,
and demoting at 32 changes scan bytes 204 and 607. Single-byte
opcode and field mutations are rejected in the LSDA-bearing comparisons.

```sh
D=research/work-items/RE-009-node115-abci-ready-drain
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay19.log
cmp "$D/offline.log" work/replay19.log
python3 -B -m unittest tests.test_digest_quorum_store_115 tests.test_abci_round_outcome_map_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Next compare the ring callback at 0x24a8510 with its tree path at
0x239c8a0, checking the deadline and remapping before the push.
