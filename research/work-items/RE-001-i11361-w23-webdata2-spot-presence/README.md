# RE-001 / #11361 / #3929: webData2 wire envelope and spot-account presence

Component: `info-api`. Worker 23. Sole target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference revisions and exact tools are in `environment.json`.
New MIT code is independently authored; no inferred source or machine-code
transplant is used. No shared implementation, registry or progress edits.

## Bounded result

This packet validates the complete **field envelope** of `webData2`, the
seven-field `spotState` subrecord and its three-field escrow rows. It adds an
independent Rust serialization model and 3,456 exact-byte fixture comparisons.
It does **not** recover every nested value or implement the HTTP handler.

A concrete wire-type finding beyond the earlier shape-only serializer packet:
`perpsAtOpenInterestCap` contains **JSON strings**, not integer asset IDs.
The earlier `RE-011-i3921-info-api-web-data2-wave3-115` implementation deliberately
used opaque placeholder types, including `BTreeSet<u64>`. Its outer function
comparison cannot establish the child payload type. Here the actual edge is
`0x2f13422 -> 0x2f15dc0 -> 0x2ec6df0 -> 0x2eb07a0`. The last function starts an
array, traverses a tree with 24-byte elements, loads a pointer/length pair at
`0x2eb08d4`/`0x2eb08d9`, writes quote bytes at `0x2eb08f4` and `0x2eb091b`, and
calls the string escaper `0x2ecabd0` at `0x2eb0905`. These are observed bytes,
not a type inferred from a public API example. The Rust adapter accepts strings
in existing iterator order; tree construction and comparator recovery remain out
of scope.

The parent suppresses `spotState` when **both** balances and escrows are empty,
even if portfolio margin is enabled, a ratio is present, or all three token maps
are present. In contrast, serializing that spot account on its own retains those
fields. Present empty token maps are `[]`; absent maps are omitted. This difference
matters when composing a real reply rather than testing each serializer alone.

## Evidence

All addresses are ELF virtual addresses. `replay.py` authenticates the full ELF,
parses actual `.eh_frame` FDEs, decodes complete selected extents, reads literal
pointers and lengths, follows each parent field wrapper, and checks 61 exact
instructions. `measurements.json` records 20 complete FDE hashes, all field keys,
writer targets, value offsets and anchor bytes. `static.txt` retains full raw
Capstone disassembly for the three records and eight wrappers, plus focused
helper instructions. No normalization masks or runtime observations are used.

Main extents: parent `0x2f13180..0x2f134a9` (809 bytes), spot account
`0x2f0eb30..0x2f0ed5c` (556 bytes), escrow `0x2f0e770..0x2f0e8b6` (326 bytes).

The 13 mandatory fields, in emission order, are:
`clearinghouseState`, `leadingVaults`, `totalVaultEquity`, `openOrders`,
`agentAddress`, `agentValidUntil`, `cumLedger`, `meta`, `assetCtxs`, `serverTime`,
`isVault`, `user`, `twapStates`.
There is no `type` or `height` field in this serializer.

| Following field | Value offset in parent | Presence condition |
| --- | --- | --- |
| spotState | `+0x10` | qword at `+0x30` OR qword at `+0x48` nonzero |
| spotAssetCtxs | `+0x1b0` | length at `+0x1c0` nonzero |
| optOutOfSpotDusting | `+0x242` | byte true |
| perpsAtOpenInterestCap | `+0x200` | count at `+0x210` nonzero |

The first condition is checked at `0x2f133a7..0x2f133b1`; it does not inspect the
portfolio-margin flag or optional maps. The spot value is passed through
`0x2f16000 -> 0x2ebd2c0 -> 0x2f0eb30` (tail edge at `0x2ebd37a`), connecting
these independently inspected records directly.

| Spot field, in order | Offset within spot | Omission rule |
| --- | --- | --- |
| portfolioMarginEnabled | `+0xa0` | omit false |
| balances | `+0x10` | always present, including empty array |
| evmEscrows | `+0x28` | omit when length at `+0x38` is zero |
| portfolioMarginRatio | `+0` | omit absent option; retain present zero |
| tokenToPortfolioBorrowRatio | `+0x40` | omit sentinel `0x8000000000000001` |
| tokenToPortfolioSupplyRatio | `+0x60` | same sentinel, independent check |
| tokenToAvailableAfterMaintenance | `+0x80` | same sentinel, independent check |

The map helper emits arrays of `[integer, quoted-decimal-text]` pairs. The model
consumes the existing map iterator order rather than imposing an additional sort.
The escrow iterator calls `0x2f0e770` on both slice paths (`0x2ec23ec`,
`0x2ec2436`). Rows contain `coin` at `+0`, `token` at `+0x18`, and `total` at
`+0x20`, in that order. Token reads a full qword at `0x2ebb8d9` and invokes the
unsigned integer writer. Total uses `0x2ebfd30 -> 0x2edf980`, which loads binary64
and quotes formatted text. The Rust boundary accepts **already formatted text**;
it does not substitute Rust's default float formatter for the target formatter.

Prior leads, rechecked against this ELF: the web-data2 wave3 packet above,
`RE-012-node115-spot-state-json-schema`, and
`RE-004-node115-twap-state-number-text`. No files in those packets changed.
Their files and the two reused ELF-parser tools had no diff against fetched
`origin/main` at inspection time. The fresh target digest is authoritative.

## Reproduce

From repository root on the authorized Linux checkout:

```sh
python3 -B research/work-items/RE-001-i11361-w23-webdata2-spot-presence/replay.py
(cd research/work-items/RE-001-i11361-w23-webdata2-spot-presence && sha256sum -c MANIFEST.sha256)
```

Requires Python 3, Capstone 5.0.7, the repository's static ELF/FDE readers, the
captured artifact as data, and rustc 1.95.0. No Cargo dependencies, lockfile,
network, target execution or services. Exact build command is `rustc
--edition=2021 -Dwarnings <packet>/model.rs -o <temporary-output>`; the test build
adds `--test`. Builds are sequential (one job). Temporary authored executables
are created and run only under `work/w23/`; no target instructions are executed.
`--record` explicitly regenerates measurements/results/raw evidence; the default
checks them without modifying the packet. Manifest paths are packet-relative.

`make doctor`, `make verify`, and `make reproduce` passed; verbose logs are under
`work/w23/`. Doctor reports Ghidra unavailable; Capstone/binutils suffice for this
bounded static task. Full suite/catalogue remain the coordinator's responsibility.
`checks.log` contains concise outputs, and `results.json` records fixture count
and the SHA-256 of all 2,573,712 output bytes without storing 2.5 MB of repetition.

## Implementation and limits

`model.rs` implements the ordered envelope, optional-field rules, spot account,
escrow record, JSON string escaping and unsigned integer emission with standard
Rust only. Other nested values and balance rows are explicit adapter inputs.
Synthetic balance rows and empty placeholder nested arrays in the tests are
**not** claimed to be valid node-state replies. The fixture program is not an API
service. Production integration needs genuine nested serializers and synchronized
state.

The matrix covers 27 absent/empty/nonempty map combinations, 16 combinations of
margin flag / ratio presence / balance presence / escrow presence, and eight
combinations of the remaining parent optional fields: 3,456 cases. It compares
both the embedded parent and standalone spot account byte-for-byte with a separate
Python expectation builder. Boundaries include omitted versus zero/false/null,
empty versus populated arrays, zero and maximum u64 token values, negative-zero
text, empty and escaped strings, UTF-8, map-pair order and all output-byte failure
positions in a dedicated Rust writer test. Three wrong wire layouts are rejected;
changing the parent spot guard from JE to JNE is decoded and rejected by the
instruction validator.

These are static-grounded model checks, **not target differential execution**.
Allocation failures, invalid native memory, float rounding, other child serializers,
ABI equivalence, helper closure, relocated source-byte matching, two-build identity,
state lookup and runtime HTTP dispatch are not established. Existing target helper
hashes are evidence identities, not proof of authored-code byte equivalence.
No progress gate is requested. Next: recover the complete `assetCtxs` element
serializer and state-to-reply construction so this envelope can be populated from
real reconstructed state.
