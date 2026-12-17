# RE-008 · Which ordered consensus writers match the complete #115 FDEs?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
[signing](../RE-008-node115-consensus-signing-bindings/README.md) and
[timed row](../RE-008-node115-consensus-timeout-writers/README.md) comparisons.
All addresses are virtual addresses before applying the PIE load bias.

## Evidence

Change types: non-ui

Test results: [Original build](validation.txt) and [associated address build](associated.txt). The four tests include
[map cases](map_cases.rs) with both sinks, nonzero prefixes, duplicate
replacement, reverse insertion order, zero to 256 keys, compact width changes,
raw recovery bytes and partial counts on checked overflow. All ten specializations
are tested. The test executable uses the same sources with the test configuration.

Proof of change: [The Rust specializations](maps.rs) and pinned prior writers,
[unlinked sections](bodies.bin) and [comparison records](records.json).
The [map address specialization](map_address.rs) adds two matches
in the [second build](associated.json). The [second object excerpts](associated.bin)
also reproduce the first four sections unchanged. Only the last two are
added to the registry from that build. The first three and fifth rows
replace earlier failed comparisons in the live catalogue.
The original [negatives](../RE-008-node115-consensus-signing-bindings/records.json)
are preserved. Each new row uses the entire Rust function and target FDE.

| Operation | #115 entry | Incoming calls | Raw equal | RELAs |
| --- | --- | --- | ---: | ---: |
| Address to integer map, bytes | 0x51ff790 | 0x4e0585e, 0x4e05b54 | 756/781 | 7 |
| Address set, bytes | 0x542d2c0 | 0x4e05894, 0x59cdf94 | 699/721 | 6 |
| Address set, size | 0x542d860 | 0x4e05a70, 0x5b5c20d | 649/676 | 7 |
| Timed signatures, borrowed size | 0x5200e60 | 0x4de6652 | 713/743 | 8 |
| Address to integer map, size | 0x5200190 | 0x4e05a3a, 0x5b5c26d | 736/761 | 7 |
| Timed signatures, size | 0x5200810 | 0x4de6682 | 775/800 | 7 |

Runtime logs: [validation.txt](validation.txt) and [associated.txt](associated.txt). From the repository root run
`python3 -B research/work-items/RE-008-node115-consensus-tree-writers/replay_trees.py`
and repeat with `--associated`.
The replay checks the node digest, FDEs, caller instructions, source symbol
specializations and cross-unit definitions. Only independent Rust tests run.

## Observations and interpretation

The one-unit object shared a leaf test. The two-unit ThinLTO build produces
the duplicate test in the target. For example, at 0x51ff790 + 0xa3 the
zero-height edge goes to +0x134. Both +0x122 and +0x13b read the 16-bit
node length at +0x13e and both paths branch to +0x8e. The original Rust
set and integer-map loops are unchanged. The timed map writes the length,
then each address followed by the round and signature. Its borrowed size
counter charges 20 inline and calls 0x542cb90 at +0x250. The tuple returns
the final result as in the earlier timed writer. The comparison uses a
C-layout signature view with checked field offsets 0, 32 and 64.

The first build still computes the address of each key before the size
call. In the second build a trait associates that operation with the map
and both status callers are retained. The encoder still writes all 20 bytes
to the byte sink. Both counters omit the address calculation and pass the
writer in RDX. The timed count calls 0x58223a0 at +0x21e and the registered
round writer 0x542c7d0 at +0x249. These are observed compiler choices.
The Rust trait name and organization are reconstruction choices.

The only comparison fields are four-byte PC-relative RELAs with addend
−4. Each complete body also compares byte for byte after resolving its
operands. The replay verifies the full path, length, coordinates, object
pointer relocation and target relative pointer at 0x64a3718, 0x64a2068
and 0x64b0ef0. These identify navigate.rs 534:47 and 161:36 and the checked
addition at write.rs 78:9. The two panic slots are 0x64df830 and 0x64df520.
Changed opcodes, displacements and location pointers are rejected. No
vtable is used by these six bodies.

The bindings are per function. The same local size primitive is used
for two independently registered target specializations at 0x5822850
and 0x5822b90. The local compact bodies are 637 and 149 bytes in
the first build and 566 and 149 in the second, compared to 640 and 180
in the target. The local address byte writer changes from 118 to 107
bytes in the second build. The replay independently
checks the prior registered callees. It does not establish one linked
layout or the original flags.

## Historical replay and remaining scope

Replacing three failed entries caused the frozen signing replay to reject
helpers.tsv. Its lookup used the current result for each old mismatch.
Eight Wave 20 dependencies had also switched from original object bytes
to linked bytes. The [reference check](../RE-008-node115-consensus-signing-bindings/references.py)
now validates replacement coverage and reads the earlier hashed sections
and original relocation lists to reproduce the historical rows.
Run `python3 -B research/work-items/RE-008-node115-consensus-signing-bindings/references.py`.
[Replay log](references.txt) shows the unchanged 300-row hash.

The direct inventory advances from 279 to 285 of 300, or 110,298 of
121,063 bytes. The remaining 15 are in associated.json under coverage.missing.
The four unequal ordered writers retain their raw sections and relocation
lists under gaps. No padding or alignment is applied. The QC size writers
call two limb helpers and the TC byte writer inlines the round. These are
the next compiler boundaries to resolve. No consensus milestone or
whole-image gate changes.

## Replaying the writer builds on main

The [Linux recheck](../RE-008-node115-consensus-attachment-reader/reconciliation.log)
repeats both builds and the later [timed map](../RE-008-node115-consensus-timed-map/README.md).
All four former extent failures at 0x51ff790, 0x5200190, 0x542d2c0
and 0x542d860 have complete replacements. The three certificate
specializations at 0x51ffaa0, 0x5201150 and 0x51ff410 remain unequal.
The historical reference replay above describes the original branch.
Current main also has later linked helper registrations.
