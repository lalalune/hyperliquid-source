# RE-007 #3920 · DEX and local book bounds on two state layouts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0739e987a2. Which panic paths distinguish the read and write
selectors in the [original comparisons](../RE-007-node115-dex-registry-logic-byte-matches/)?

## Evidence

Change types: non-ui

Proof of change: Four existing intervals replace 40 previously placed
operands with unlinked compiler output. They match 648/780 raw bytes
and 620/620 bytes outside 40 RELAs. None matches raw throughout.
No new start, library match or acceptance gate is claimed.

Test results: Both clean Rust 1.95.0 builds agree. The verifier checks
the prior unique registrations in preparation mode and the replacement
bindings during replay. It rejects 780 one-bit corruptions and eight
alternate valid Locations. Five tests cover both state layouts, two
local indices, writeback isolation, missing houses and invalid local
indices including asset 9,999.

Runtime logs: [Offline replay](offline.log), [unlinked bodies](bodies.bin)
and [raw comparisons and fields](records.json). Run `python3 verify.py`,
`cargo +1.95.0 test --offline --locked --manifest-path probe/Cargo.toml`
and `sha256sum -c MANIFEST.sha256` here. No captured code ran.

## Target observations

| Example call | FDE | Bytes | Vector | PerpDex Location | Book Location |
| --- | --- | ---: | --- | --- | --- |
| 0x55631b4 | 0x5aedf90 | 192 | +0x3ac0 | 34,33 | 19,47 |
| 0x55668e4 | 0x5aee050 | 192 | +0x4630 | 34,33 | 19,47 |
| 0x5441455 | 0x5b03a10 | 198 | +0x4630 | 29,29 | 14,16 |
| 0x543f835 | 0x5b03ae0 | 198 | +0x3ac0 | 29,29 | 14,16 |

The quotient of the unsigned asset number by 10,000 selects a 512-byte
row. The remainder indexes its first vector with stride 288. An invalid
quotient unwraps error 0x156 through GOT 0x64df6a0. For a valid quotient,
the same error drops at 0x42320d0 before the second check. The 192-byte
pair unwraps a missing option through 0x64df830. The 198-byte pair passes
index and length to the bounds panic through 0x64df620. All four bind
both paths, literal bytes, the Debug vtable, cleanup and unwind imports.
Only the four-byte compiler fields in the records are masked.

The [probe](probe/src/) adapts the MIT row and indexing projections,
the [PDI getters](../RE-007-i3920-dex-registry-upper-indexers/) and
the [limits error](../RE-007-node115-dex-registry-limits/probe/support/).
Source coordinates deliberately reproduce the observed panic records.
Read and write names describe an inferred borrow distinction. The
contents of the selected record, the rest of the state and the
implementations of callees remain unproved.
