# RE-010 exchange stake gate from live record types

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which DEX clock controls arm 0, and how do all four categories reach the
final account check at 0x2c59480? Scope covers the exchange stake and clock
code, tests and this packet.

## Dependency blocker

The HIP-3 registry exposes `Hip3State.deploy_time` as a validated pair of
`Date` and `Time` from `src/node115-date-time-display/src/lib.rs`
(SHA-256 before this change
`3b373cae2a0e3ded77b7d550ca669bd66028274a4f380f64ddd6f133242579a7`).
These types kept every field private and provided only construction and
text formatting. The exchange needs the numeric ordinal, second and
nanosecond words at DEX +0x45c. Reading the native fields through a Rust
memory cast would rely on an unrelated layout. The minimal dependency
change exposes the validated input pairs through two read-only methods.
Month lengths are shared with the existing constructor. The display
qualifier and stake replay check that this unblocks the registry input.
Two local manifests pinned the previous source. After rechecking the
display qualifier, HIP-3 record verifier and 3,520 reference fixtures,
the live source rows in RE-012-date-time-display-115 and
RE-007-node115-hip3-record-source were updated. Their original result
files are unchanged.

## Observations

At 0x2c58c9f the selector forms the end pointer using owner +0x7d0
times 0x510 and the base at +0x7c8. The iterator at 0x292deb0 skips
the i64::MIN sentinel at row +0x378. It compares the 20 bytes at
[row +0x4a0] +0x70 with the supplied address.

The [HIP-3 writer](../RE-007-node115-hip3-disabled-state-writer/) identifies
the same row, including the parent at +0x378. The serializer passes
parent +0xd0 to 0x449dbc0. 0x449dc84 derives state +0x14, writes the
eleven-byte name `deploy_time` using two overlapping immediates and
passes the field to 0x41b0e20. The eight-byte and four-byte reads at
0x292dfa0 and 0x292df94 cover these exact twelve bytes at row +0x45c.
The tag loaded at 0x449dd67 is state +0x20 or row +0x468.

| State | Units for a matching HIP-3 deployer |
| --- | --- |
| Na (0) | 1 |
| UserDisabled (1) | 0 with override, otherwise 1 through deployment plus 183 days inclusive |
| ValidatorDisabled (2) | 1 |
| m (3) | 0 |

The existing snapshot field `disabled_at_secs` is kept for compatibility.
Its HIP-3 value is the deployment timestamp. The spot branch continues to
use a separate timestamp map. The full gate writes override zero at
0x2c5969c. The two override modes are also compared directly in arm 0.

`Exchange::check_stake_requirement` reads the exchange registry, pairs
and [Aqav2 roles](../RE-010-node115-exchange-aqav2/). The account,
validator, token and outcome records, clock, chain and subaccount keys
are borrowed from the caller. The public snapshot API remains available.
Account checks precede token access, the four products are collected in
selector order and the final stake comparison admits equality.

## Evidence

- Change types: non-ui
- Test results: [records.json](records.json) covers 646 mixed inputs in three
  layouts. All 1,938 comparisons agree, including 873 successes, 198 link
  refusals, 408 cap refusals, 447 stake refusals and 12 token bounds stops.
  Every one of 15 mutations changed a result. The previous HIP-3 writer
  verifier also passed all 1,040 static controls.
- Proof of change: `src/exchange/tests/stake_gate.rs` checks the four
  registry tags, simultaneous categories, and the priority of account
  refusals over token bounds. In case 40, redirecting +0x45c to +0x450
  changes the requirement from 170 to 220 trillion units and flips the
  result from success to 0x11a. The test uses distinct settlement and
  deployment times.
- Runtime logs: [validation.txt](validation.txt) includes offline commands,
  earlier control setup failures, corrected replay and build excerpts.
  From the root run
  `python3 -B research/work-items/RE-010-node115-exchange-stake-gate/verify.py`.
  Use the locked Rust 1.95.0 graph with crates cached. The verifier
  regenerates `work/exchange115/stake-gate-{inputs,target,rust}.txt`.

## Limits

The verifier follows 40 FDEs with the repository's offline instruction
interpreter. It reuses the [account fixtures](../RE-010-node115-exchange-stake-inputs/)
and [spot contracts](../RE-010-node115-exchange-spot-stake/). The earlier
empty market and 0x29ec3c0 cleanup shortcuts are removed in this replay.
Memory allocation, release, memcmp, reporting and token bounds diagnostics
use contracts. Seeded records include up to four HIP-3 DEXs plus Main,
up to three distinct quote IDs, and up to two children. The three layouts
exercise compact rows, wrapped delegation rows and selected tree leaves.
Malformed native objects, large-map growth, unwinding, exhaustive overflow
paths and complete compiled identity remain open. No catalogue credit
or gate change follows from these behavioral comparisons.
