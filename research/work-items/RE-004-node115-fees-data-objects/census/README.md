# RE-004 · Fees data census: fees-exclusive data objects against the builds of compared fees windows (partial)

- Issue #3913 (fees). Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is only read.
- Status: partial data closure. No window is registered or changed. No gate is requested.

## Question

[RE-002-node115-data-objects](../../RE-002-node115-data-objects/README.md) lists 87 data objects (1,825 bytes) that only fees code
reaches and that no build in its `harnesses.txt` reproduces (`objects.tsv.xz`: owner `fees`, equal bytes below size). Almost all
are reached by fees windows that are already compared: field-name strings of the fees serializers, `expecting` texts, the
ValidateCrossSupportAddArgs Debug strings, source paths of panic Locations and the 0xfe address constant of daily_fee_sweep.
RE-002 never compared the builds that produced those windows.

## Method

[build_compare.py](build_compare.py) rebuilds, unchanged, the sources of the compared windows (five serialize/serde census harnesses,
the solvency and daily-fee-sweep crates, the fees rmp wave-1 and stream-E1 sources, and the corrected Debug harness of the parent
packet), reruns the builder and location sub-packets through their own `build_compare.py`, and runs RE-002's `compare.py` on every
build. An object counts as equal when a compiled function paired with a node function references it and the complete compiled
object has the node's content (RE-002's rule). [results.json](results.json) has the verdict per object and build;
[offline.log](offline.log) is the raw run. [check.py](check.py) recomputes the scope from `objects.tsv.xz`, checks every text
against the node and every verdict against its builds.

Tool fix: RE-002 `compare.py` stopped with a TypeError on the wave-4 census build: a relocation of a paired function pointed into
code outside the decoded .text instructions (0x6374a16, 0x6374e36), where `Target.operand` has no instruction. Such a relocation
is now skipped (no verdict), as RE-002 already does for code targets. Earlier builds never reached that case.

## Result

| Builds | Objects | Bytes |
| --- | ---: | ---: |
| in scope | 87 | 1,825 |
| equal in at least one build | 83 | 1,715 |
| open | 4 | 110 |

Equal objects by the only build that has them (19 objects, 270 B, are equal in several): serde wave-2 census 17 (656 B), ser4 14
(231 B), Debug harness 10 (190 B), ser3 8 (101 B), solvency 4 (56 B), stream-E1 2 (54 B: `struct NewFeeSchedule`,
`tuple struct CollectedBuilderFees`), locations 3 (67 B), ser1 2 (33 B), ser2 2 (5 B), builders 1 (32 B), daily-fee-sweep 1
(the 20-byte 0xfe address constant 0x929d7c).

Open:

- 0x6493610 (Location `l1/src/fees/compute.rs:45:42`) and 0x444209 (its path text): reached only by 0x46a6860, whose build is a
  near miss (parent README, landing-pad tail differs), so no build pairs it.
- 0x6452bc8 and 0x64690b0 (Vec Debug vtables): bytes equal, verdict `callee`: the node calls `DebugList::entry` through the GOT
  in 0x22f4a30 / 0x3d81880, our builds inline it. Unknown build condition.

Scope limits: objects shared with other owners, and fees objects with some equal bytes, are not in this census. `objects.tsv.xz`
is RE-002's snapshot and is not regenerated here.

Reproduce: `python3 -B research/work-items/RE-004-node115-fees-data-objects/census/build_compare.py` (rustc/cargo 1.95.0, offline
cargo cache, several minutes) then `python3 -B research/work-items/RE-004-node115-fees-data-objects/census/check.py`. Test:
`tests/test_fees_data_census_115.py`.
