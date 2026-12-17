# RE-006 #3915: secondary TWAP take before live-order removal

Component: orderbook. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `4a89a31fb10bae9feb657af6aa7bb410c18c8736`. New work is MIT.

The finish recovery previously required the caller to supply a passed precheck.
This increment recovers the separate-map mutation performed by that precheck
and joins its miss continuation to the existing `node115-twap-finish::prepare`.
A secondary hit removes and returns its record without touching the live order,
even when the same user/ID exists in both maps. A secondary miss prunes an empty
secondary user before falling through. This differs from the live take's
missing-ID behavior, which preserves an empty user.

## Scope and overlap

The new API is `node115_orderbook::twap::secondary_take`. No existing engine
behavior is changed. `Secondary` is a logical unique-key map; `Record` preserves
the opaque 0x58 bytes and excludes the native absence tag 2 at byte +8.
`prepare` returns either the alternative record with caller finish context, or
the existing live prepared result/error. The alternative status builder remains
external. The name secondary describes the separate storage, not a proven
business meaning such as pending or historical orders.

Consulted component ownership, empty seed-candidates.json, finish-115,
finish-source, order-ring-miss, due-batch and the preceding result-reducer packet.
Latest main was inspected with git show/ls-tree and scoped git grep/diff: the
spot sizing increment is integrated; the prior result reducer is not. No
secondary precheck implementation was found. Exact fetched revisions and source
hashes are recorded in validation.json. Earlier commits/packets are unchanged.

## Original observations

Addresses are linked ELF virtual addresses; upper bounds are exclusive.
`static.json` records authenticated actual .eh_frame ranges, hashes, selected
original instruction bytes, all calls, relative relocation bindings and caller
edges. Four FDEs are completely decoded with direct branch membership checks:

| Role | Spot range | Perpetual range | Instructions each |
|---|---|---|---:|
| Secondary take | 0x5a11970..0x5a11b7a | 0x5a11b80..0x5a11d8a | 117 |
| Inner removal | 0x4ddcd70..0x4ddd0af | 0x4ddbc50..0x4ddbf8f | 184 |

* At 0x5a11985, the lookup receives tracker +0x38. User lookup result tag
  other than 1 writes absence byte 2 directly to output +8.
* Tree-selected user payloads have stride 0x20. Ring-selected users use stride
  0x38 and payload +0x18 with a checked logical index and a single wrap
  subtraction. Both invoke 0x4ddcd70 with the requested ID.
* After that call, both arms check the selected inner map's length at +0x18,
  independently of the returned tag. Zero invokes outer entry removal at
  0x5a11a98. Its returned storage is released as a ring allocation or drained
  as a tree. Nonzero returns without pruning.
* The inner ring arm calls search 0x57f4350. Miss writes output byte +8 = 2.
  Hit selects a 0x60-byte keyed row: key +0, record +8, tag +0x10. It moves
  the shorter side via 0x580d190, decrements length, and returns the 0x58-byte
  record. Equal move distances choose the head-side arm. This packet records
  that branch but does not implement the native physical move helper.
* The inner tree arm invokes 0x51d56a0. Its post-call length is checked for
  strict `< 32` demotion. The returned record is retained across demotion.
  The helper's internal tree deletion and conversion are not reconstructed here.
* Caller 0x5a105a1 invokes the spot precheck. Byte +8 != 2 branches directly
  to 0x5a1068c: copy all 0x58 bytes behind a zeroed 16-byte output head.
  Only absence reaches the live map at tracker +0x18. Perpetual caller
  0x5a10291 invokes the twin precheck; the existing finish packet establishes
  the equivalent take-body shape.

Complete instruction comparison of each twin pair resolves RIP operands to
absolute targets and internal branch operands to body-relative offsets. All
other operands remain intact. Differences are only the explicitly listed
external calls (four sites in the wrapper, two in the inner removal).
This is target-to-target comparison, not compiler-produced Rust byte identity.
No call-target or data difference is hidden as a wildcard. Lookup, deletion,
conversion, drop, deallocation and panic callees are enumerated, not claimed
as closed merely because an FDE or relocation exists.

## Reproduce and controls

From repository root on the assigned Linux build checkout:

```sh
make doctor verify > work/worker22/doctor-verify.log 2>&1
bash research/work-items/RE-006-i3915-orderbook-rebuild-secondary-take/replay.sh
make verify > work/worker22/secondary-final-verify.log 2>&1
```

Replay is static-only and offline, uses at most two build jobs, and writes only
under ignored work/ and Cargo target/. It compares freshly generated static
and mutation results with the retained originals. Python/Capstone, binutils,
Rust versions, lockfile and authored-source hashes are in validation.json.
checks.log preserves the focused output with one trailing blank line dropped. No target instructions are executed or
emulated. No inventory or literal interpretation changed; reproduce is not
required for these instruction/transition checks.

Four new Rust tests pass in debug and release. Debug also runs the preceding
reducer (4 tests) and live take (2 tests): 10 total. Coverage includes both
market routes; IDs 0, 1 and u64::MAX; matching IDs in both maps; all 256 tag
bytes; byte-preserving returns; all-missing and ID-missing cases; empty-user
pruning; unrelated users/orders; live market-bound failure after removal; and
collection sizes 0/1/2/31/32/33/64/65. These sizes test logical preservation,
not native ring/tree ABI. Caller reason/time/user/ID context survives a hit.

Eight in-memory instruction corruptions are rejected with target digest/FDE
checks deliberately bypassed. Seven independently compiled Rust mutations
fail unchanged tests: sentinel, tag offset, missing/incorrect pruning,
non-removal, wrong ID, and ignoring the secondary hit. Unmodified standalone
Rust passes. Full mutation failure output remains under work/worker22.

The initial twin checker incorrectly included the entire printed operand string
when comparing a register, producing a false mismatch on RIP-relative LEA.
It was corrected to compare each typed operand independently; full static
checking was rerun successfully. No target or test failure was bypassed.

## Limits and next question

No gate changes. Logical recovery assumes valid unique-key maps, non-sentinel
stored records and normally returning lookup/removal/allocation helpers.
The native tree/ring representation, corrupt-pointer behavior, physical shifts,
promotion/demotion allocation, allocator failure/unwinding, remaining helper
bodies and alternative finish status/event construction remain open. The API
models a normal transition, not the entire native function's ABI or exceptional
behavior. Compiled Rust raw/normalized identity and whole-node equivalence are
unmeasured. Full suite/catalogue validation belongs to the coordinator.

Next: recover the alternative-record status builder selected by the zero-headed
take result, including its fields and event/drop ordering, to continue the new
secondary-hit result through finish without discarding caller context.
