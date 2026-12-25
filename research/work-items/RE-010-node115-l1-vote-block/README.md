# RE-010 #3924 · validatorL1Vote in a block: the prune of the vote tracker and the state that a decision changes

- Component ID: action-dispatch (issue #3924, arm 21). The tracker, its votes and the apply step were known. This packet
  adds what a block needs around them: when old votes leave, what arm 21 weighs, and which map vote C writes.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Only static ELF reads and the offline interpreter `tools/x86_115.py` were used. The node was not executed.
- Prior work: [RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/README.md) rebuilt
  0x3cea030 and 0x3877970 from Rust source and states the same predicate. Its deque body 0x4550620 does not match yet;
  here that body is interpreted. [RE-001-node115-foundation-bucket-run](../RE-001-node115-foundation-bucket-run/README.md)
  has the runner 0x422dbb0. [RE-010-node115-l1-vote-apply](../RE-010-node115-l1-vote-apply/README.md) has the apply step.
- No byte-identity claim and no byte window.

## Reproduce

```bash
p=research/work-items/RE-010-node115-l1-vote-block
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"     # re-derives the three tables (~100 s)
(cd src/action-dispatch && cargo test --offline --test l1_vote_prune_115)
(cd src/hl-node && cargo test --offline --lib l1_votes)
```

Tools: Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

**When.** The begin-block function calls the timed bucket `validator_l1_vote_tracker_prune_expired` (name at 0x79d355)
right after the prune of the jail votes: 0x2be5ce0, 0x54bcc5f (timed) and 0x54b0610 (recording). The guard is in the
tracker: period at +0x20, last bucket at +0x28 (state +0x4078 and +0x4080; +0x4be8 and +0x4bf0 in the recording copy).
The bucket is the block time in milliseconds, 0 before 1970, divided by the period. Only a larger bucket is stored and
runs the prune. [guard.tsv](guard.tsv): 20 cases for each copy, with the same results.

**What.** 0x3cea030 keeps a vote until the block time is after its expiry. After that a decided vote leaves at once, and
an open one when the time is at least the expiry + 86,400 s (f64 at 0x459ac0; the sum saturates at `NaiveDateTime::MAX`).
[prune.tsv](prune.tsv): 176 maps in four layouts (compact, wrapped, B-tree of one and of more levels, up to 150 votes),
with each side of both limits to the nanosecond. Rows that stay are unchanged, and a dropped key goes with its own value.

**Mutants.** [mutants.tsv](mutants.tsv): every conditional jump of the three bodies and the three guards, inverted. All
83 reached jumps change a row. Five are not reached: four are the unrolled descent of a B-tree of eight or more levels,
and 0x4550a5b, in the compact body, handles a day of grace that chrono cannot represent, after the first removal.

**Vote C.** 0x2913950 writes the map at state +0x338. The signed spot token registration 0x2c54de0 calls 0x3c48b40 (slot
0x64e7d08) with state + 0x90, and that looks the token name up at its +0x2a8 (0x3c48e2f) and removes it there
(0x3c49000): the same map. So the canonical deployer that validators vote for is the user who may register a reserved
name, `SpotTokenInputs::reservations` in hl-node.

**Weight.** 0x36c5a80 gives 1 for arm 21.

## Implementation

- `VoteTracker::prune` and `prunable` in `src/action-dispatch/src/l1_vote.rs`, with `VoteKey::word` and
  `VoteKey::check_entry` for votes that are not read from the action bytes. `tests/l1_vote_prune_115.rs` replays
  prune.tsv and detects four wrong rules.
- `src/hl-node/src/l1_votes.rs`: a signed block carries `validatorL1Vote`. The step takes the tracker, the validators,
  the stakes, the row limit and the signer set from the ledgers. The ledgers store the tracker, and the begin-block work
  prunes it.
- `src/hl-node/src/perp_deploy/validator_votes.rs`: D, P and G on HIP-3 DEXes. `DexRegistry::block_growth_mode` replays the G rows of
  the `RE-010-node115-l1-vote-apply` table.
- `src/hl-node/src/engine/deployment_tests/l1_votes.rs`: signed votes of three equal validators through
  `NodeEngine::apply_block`, with a checkpoint between the second and the third vote.

| Decided vote | In hl-node |
| --- | --- |
| Q | adds or removes the restricted user |
| D, P | halt the markets of a HIP-3 DEX and set or clear its state byte |
| G | blocks the growth mode of a HIP-3 market or lifts the block |
| C | reserves the token name for the user |
| D on the main DEX | halts the market ([RE-010-node115-halt-market-positions](../RE-010-node115-halt-market-positions/README.md)); refuse the block if there is a TWAP or trigger order |
| E past its first three checks | refuse the block: that state is not in hl-node |
| O | not planned, so a block with it is refused |

The refusals of D, P, G and E that need no missing state are replies with the #115 tag.

## Limits

- The tracker of a real state is not loaded: `NodeEngine::l1_votes_mut` sets it. Without it, or without epochs,
  blocks take no `validatorL1Vote`.
- The threshold action that changes the signer fraction and decides open votes again (`l1_vote_recheck`) is not in
  hl-node.
- The local checkpoint section is hl-node's own format.
- The metric or log that the finished path touches (`Once` at 0x64f01d8) is counted, not modelled.
- No progress gate is claimed.
