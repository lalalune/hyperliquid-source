# RE-010 · Exchange global vote selection and removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT changes in
`src/exchange/src/{global_vote,orchestrator,lib}.rs` and
`src/exchange/tests/global_vote.rs`. Which admitted votes can select a
proposal, and what survives a failed application?

[Validator dispatch](../RE-010-node115-validator-dispatch/README.md)
and the [outer call](../RE-010-referrer-action-115/README.md) bound the
scope to action 20 after common admission. The [global selector
study](../RE-001-node115-global-source-handoff/README.md) and
`action_wire::user::nested::global` supply case-sensitive variant names.
The entry FDE is 0x2bf00f0..0x2bf1e87. Addresses below refer to this
image only. [records.json](records.json) records FDE hashes, offsets,
imports, relative relocations, selected instruction bytes and traces.

## Observations and interpretation

* The original user is in RDX and the owned 240-byte candidate in RCX.
  The chain byte at owner +0xb9a selects 0x64dfff8 → 0x64efc80 →
  0x14c4570 for 3, or 0x64e0000 → 0x64efcb0 → 0x14c4020 otherwise.
  Interpreting both builders recovers two and five distinct 20-byte
  addresses including immediate operands, and words 1,1 at +0x18,+0x20.
  All seven values agree with the startup quorum constants in node-runtime.
  0x149e4b0 returns zero on a match. The call at 0x2bf01c9 via 0x64e6478
  to 0x36ca5b0 consults +0x3f08 and epoch +0x3f60. For duplicate signer
  bytes at row +0x40, the last matching 32-byte key in order wins.
  Failure of both tests returns 0x95 at 0x2bf045e.
* After subtracting 20, compares at 0x2bf023a, 0x2bf0244 and 0x2bf034a
  recognize 10, 31 and 84. Index 73 also requires byte +8 equal to one
  at 0x2bf0472. Thus words 30 (l), 51 (G), 104 (LL) and 93 (zz true)
  go through 0x2bf03e3 → 0x2420c90. It clones the same set via 0x2463400
  and clears both trailing words. The ordinary path at 0x2bf0323 borrows
  the group unchanged. Both enter 0x2699750 → 0x28b02b0 with +0x3d40.
* 0x28b03fc and 0x28b0683 process a current validator key (lookup
  0x37141b0) before the listed address. 0x2db0e70 → 0x2422a40 finds
  or creates the outer record at +0x3d58. Its default word is 0x86.
  At +0xf0 the inner tree has 240-byte keys and 64-byte values.
  An existing proposal bypasses the count at 0x28b07c4/0x28b0815.
  Otherwise 0x238f770/0x238eed0 traverse proposals and count matches
  for the current voter part. The unsigned comparison with 0x897 at
  0x28b1330 skips creation from 2,200 onward. Other voters' proposals
  do not consume that allowance.
* 0x2dbb700 → 0x2421da0 creates support. The calls at 0x28b149d and
  0x28b1525 surround insertion (0x2dc4330 key or 0x2dc6e60 address).
  Only a false-to-true transition selects the candidate. A weight change
  that already satisfies the test before insertion does not trigger it.
  0x28a9b70 via 0x36c7f70, 0x422e0f0 and 0x4351520 checks the active
  snapshot and requires 3 × selected stake > 2 × total in wide arithmetic.
  Missing snapshot and sum overflow fail. At 0x28a9d54 the slot 0x64e0160
  resolves to 0x14cf1d0. At 0x14cf4de the intersection count must be at
  least the word at +0x18. The role of +0x20 remains open.
* Word 0x86 returns 0x1a2 with a zero byte. On selection the two routes
  pass through 0x2bf0424 → 0x2420b60 (clone and clear thresholds) or
  0x2bf04bd (borrow). The locations 0x642fa50 and 0x642fa38 resolve to
  impl_global.rs lines 970 and 974, column 46. Both call 0x28abef0.
  It overwrites RDX and RCX. There is no observed second group test.
  0x2dccdf0 removes the outer record, 0x26e0340/0x1d5dbc0 traverse the
  active tree, the selected address set is collected and the round is
  discarded, including competing proposals. Cleanup includes 0x24726c0.
  The call at 0x2bf0528 to 0x28cd7a0 observes an empty round. Success
  returns 0x1a2 and one. An error is forwarded without restoring votes.

## Evidence

Change types — non-UI. Offline only. Run with cached dependencies from
the repository root. [validation.txt](validation.txt) includes the
toolchain, source hashes, actual command excerpts and integration checks.

```sh
G=research/work-items/RE-010-node115-exchange-global-vote
python3 -B "$G/verify.py"
python3 -B "$G/identity.py"
(cd "$G" && sha256sum -c MANIFEST.sha256)
```

The Python interpreter reads selected instructions from the pinned ELF.
Only the independently authored Rust comparison is run natively. The
builders are placed into synthetic initialized slots. The interpreter
models memory primitives, successful allocation, first deque growth,
small sorted set collection, empty conversions, selected byte copies and
drops. 0x3bcb550 supplies synthetic weights in compact 40-byte rows from
the snapshot iterator. The downstream handler supplies a chosen status.
The quorum tests, map insertion, voter selection, removal and caller
branches use target instructions. See Trace.calls and Trace.slots for
the exact boundaries. No captured process or network is involved.

The 2,963 submissions across 1,711 sequences matched in every observed
field. They cover all chain bytes, single-byte address changes, duplicate
signers, two roles, missing, changing and overflowing weights, exact two
thirds, both vote orders, repeated votes and competing scalar proposals.
There were 1,221 unauthorized, 1,354 pending, 130 selected successes and
258 selected failures (189 × 0x155, 69 × 0x158). All 388 applications
saw an empty round. Eight additional four-level tree cases compare the
final candidate count with Rust building the round by submission. Both
voter types cover 2,199, 2,199 plus a foreign proposal, 2,200 and an
existing proposal at 2,200. The duplicate bypasses the count. A Rust
test separately joins a different voter's proposal at the limit.

The ignored work/exchange115/global directory retains inputs, target and
Rust projections, plus census counts. Each input is reset, chain, user,
word, payload, response and signer/weight pairs. Each projection is
status, live selection byte (zero for error), call count, any selected
word, first payload byte and round length, then pending count and ordered
proposals with word, payload and two length-prefixed voter lists.
Fourteen single-byte controls changed a projection, handoff or count.
The 0x2420b6a edit affected the cleanup handoff alone. An earlier high-word
setb to setbe trial at 0x422e25f was inconclusive because both quorum
tests passed. Changing the multiplier at 0x422e24e distinguishes the
strict boundary.

## Limits and negative results

Rust uses deterministic Map encoding as owned identity for typed actions.
This assumes equal typed inputs encode alike. LengthOverflow is a local
encoding error. Compared native words are 29, 30, 31, 51, 93 and 104.
The latter uses an opaque zeroed payload against a constant typed LL
value. It establishes routing only. Empty l does not exercise vector
contents. Arbitrary payload equality, native ordering, full error bytes,
initialization races, allocation failure, unwinding, snapshot materialization
and downstream effects remain outside this comparison.

[negative.json](negative.json) preserves two repeatable unlinked object
comparisons with raw bytes, relocations and differing offsets, no masks.
The opaque cleanup probe produced 665 bytes against 296 at 0x2420b60
with 280 unequal common bytes. Member clone produced 960 against 968 at
0x2463400 with 822 unequal common bytes. Neither receives byte credit.
No complete component gate, hosted CI, runtime or whole-ELF claim follows.
