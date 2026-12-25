# RE-009 #3923: threshold dispatcher case 1 rechecks the validator L1 vote tracker and applies what it decides

Question: `VoteGlobalAction::SetHardPolicy` with the tracker name `v` reaches the threshold setters with selector 1
(RE-009-i3923-hard-policy-vote-115). The setter writes the validator L1 vote tracker at `S+0x4058` and every row
of its map, then calls its dispatcher, which calls `0x5b94490` / `0x5b8b5a0` if a tracker byte is set
(RE-009-i3923-hash-signature-threshold-dispatch-115 stopped there). What does case 1 compute, and what does it do
with the result?

- Component ID: `abci` (task RE-009, issue #3923): the setters change quorum fractions of trackers that the
  block-execution path rechecks and settles. The tracker and the vote apply belong to `action-dispatch`
  (arm 21 `validator_l1_vote`, lane #3924), so the Rust model is a new module next to that lane's
  `l1_vote.rs`, reusing its `TrackedVote`, `VoteRound`, `VoteKey` and `round_quorum` unchanged. No byte window
  is added.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: written on origin/main `e99203bef2`, rebased and re-run on `9688e48399`. Uses the merged shared interpreter `tools/x86_115.py` and imports the
  merged RE-010-node115-vote-add-quorum `verify.py` (SHA-256
  `215adf26c402de2c2726eb4f02cfa224826cbf1a502d341f68168436709cdd3b`, checked at import; it loads the
  vote-tracker-record and vote-quorum-weight packets, which their MANIFESTs pin) for its harness: allocator and
  panic slots, memcmp/memcpy, the map and B-tree builders and the vote add `0x3f0e460`.
- Claim status: everything under "Evidence" was observed by interpreting the instruction bytes offline; the
  binary is never run. The names `v`, "signer fraction", "finished" and "decided" are inferences carried over
  from the cited packets. What the apply `0x50d3f40` does with a decided vote is not examined here.
- Scope included: the selector-1 path of the three setters (`0x54cf1b0`, `0x54cf3c0`, `0x2bf2a60` with the
  collectors `0x5b97860` / `0x234d370`), dispatcher case 1 of `0x54cae80` (`[0x54cb082, 0x54cb5b8)`), `0x54ca6b0`
  and `0x2beecd0`, the collections `0x5b94490` / `0x5b8b5a0` (653 B each) and `0x23489f0` (1,063 B, closure
  inlined), the closure `0x50ee500` (723 B), the round scan `0x3688520` (2,668 B), `0x3d9bd70`, the map iterators
  `0x4e19e90` / `0x262ec80`, the key clones (dispatcher tables and `0x2337c00`), the vote drops `0x563cb50` /
  `0x2ca1930` and the Vec drops `0x59d4f10` / `0x2823850`: 31 functions, all at exact FDE starts, interpreted
  together with the vote-add harness's own list (main() prints them with sizes).
- Scope excluded: the apply `0x50d3f40` / `0x50d3530` / `0x2913750` and the error drops `0x5630000` /
  `0x2c94f00` (Python hooks: the apply records the vote it receives and answers `0x1a2` or a chosen error word);
  the variant O (its clones `0x566e8e0` / `0x510e650` are not reached); unwind paths; byte identity.

## Reproduce

From the repository root, Python 3.12, standard library only (about 40 minutes with the mutants,
`--no-mutants` about 1 minute):

```sh
python3 -B research/work-items/RE-009-i3923-l1-vote-recheck-115/verify.py
(cd research/work-items/RE-009-i3923-l1-vote-recheck-115 && sha256sum -c MANIFEST.sha256)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad cargo test --offline --test l1_vote_recheck_115)
CARGO_TARGET_DIR=work/target-ad python3 -B research/work-items/RE-009-i3923-l1-vote-recheck-115/model_mutants.py
```

`verify.py` regenerates `oracle.tsv`, `summary.json` and `mutants.tsv` and exits 0 only if they equal the committed
files, the three layouts give identical rows, every scenario matches the Python model, every negative control is
rejected by at least one scenario and no reached mutant survives (`--write` rewrites them). `verify.log` is its raw
output; `model-tests.log` is the raw output of `model_mutants.py` (rustc 1.95.0; it restores the source file).

## Evidence

Offsets are from the exchange state `S`; the tracker is `T = S+0x4058` (layouts B and A) or `S+0x4bc8` (C); a
tracker row is 0x130 bytes (vote key 0xb0, value 0x80, as in RE-010-node115-vote-tracker-record).

1. **Setter, selector 1.** `0x54cf28f` takes `T+0x30` first, then `0x5b97860` collects `row+0xe8` (value +0x38)
   of every row, flat or B-tree. The loop `0x54cf250..0x54cf263` stores `q` (the caller's xmm0, `0x54cf257`) at
   `+0` and `i` (xmm1, `0x54cf25b`) at `+8` of each pointer: `T+0x30/+0x38` and value `+0x38/+0x40`. Value +0x38
   is the signer fraction a tracked vote's second test reads (RE-010-node115-vote-add-quorum), and `T+0x30` is the
   value a new entry copies (RE-010-node115-vote-tracker-record). Then the dispatcher is called with `(S, 1)`.
2. **Gate.** Case 1 of the dispatcher tests the byte `T+0x40` (`0x54cb082` B, `0x54ca8b2` C, `0x2beeed2` A); 0
   returns at once. This is the byte the tracker 0x3691520 also requires (`tracker_admission`'s `enabled`).
3. **Collect.** The dispatcher builds an L1Map iterator over `T` (flat ring or B-tree) with the captures
   `(&time, &&signer_set)`: time = `S+0x60` (u64: date word and seconds) and `S+0x68` (u32 nanoseconds),
   signer set = `&(S+0xdb8)` / `&(S+0x1928)`, the staking +0x30 set. `0x5b94490` filters it through
   `0x50ee500` into a `Vec` of 0xb0-byte votes (None word `0x8000000000000014`).
4. **Closure `0x50ee500(out, env, key, value)`.** A non-zero `value+0x7c` (finished) gives None. The time is
   compared with the expiry at `value+0x70/+0x74/+0x78` as (signed date word, seconds, nanoseconds); a time after
   the expiry gives None, an equal time does not. Otherwise `0x3688520(out, value, value+0x48, signer_set)` runs;
   `0x3d9bd70` counts its rows; with at least one row the closure sets `value+0x7c = 1` (`0x50ee5db`) and returns a
   clone of the key (table `0x91a3f4`: texts cloned exactly, Q and E copied).
5. **Round scan `0x3688520`.** For each round of the raw signature tracker at `value+0` whose byte `+0x20` is
   set (`0x36886d9`), each record is tested: the stake test `0x430a340` (slot `0x64e8ce8`) on the record's first
   set with the weights struct at `value+0x48` (fraction `+0x68`), then, only if it holds, the signer share with
   the fraction `value+0x38` (`0x3688645`): 0.0 or -0.0 passes (`0x3688aa8`), otherwise
   `count as f64 > signer_set.len() as f64 * fraction` (`seta` at `0x3688ccf`; NaN fails), where `count` is the
   members of the record's second set found in the signer set (20-byte memcmp B-tree search). A passing record
   closes the round (`movb $0, 0x20(%r13)` at `0x3688d26`) and a 0x40-byte row with clones of both sets is pushed.
   This is the same pair of tests as `l1_vote::round_quorum` (0x3686fc0 in the vote add).
6. **Apply.** For each collected vote in order, the dispatcher clones it (table `0x926a80`), calls
   `0x50d3f40(out, clone, S)` (C `0x50d3530`, A `0x2913750`: the same apply the vote handler calls when a vote
   fires), and on a word other than `0x1a2` drops the error (`0x5630000` / `0x2c94f00`) and continues; the
   original is dropped (`0x563cb50` / `0x2ca1930`) and the Vec freed.

Results (`summary.json`; the tracked votes are built by the target vote add, one call per voter):

- 66 scenarios x 3 layouts = **198 runs, 0 mismatches against the model, 0 halts, the three layouts give
  identical rows.** 603 tracked votes, 250 decided and applied (3 with an apply error); 54 finished before the
  step, 53 without a round, 6 expired. Every run checks: applied
  votes and their order, the error drops, the stored pair in `T` and in every row, the finished and pending
  bytes, every allocation freed with its size and **no byte of the scenario's heap image changed outside
  `T+0x30..+0x40`, value `+0x38..+0x48` of every row, and the finished and pending bytes of the decided votes**.
- Covered: tracker maps flat, wrapped, one-leaf and two-level B-tree; weights maps in all four forms; votes of
  kinds D, Q, C, P, G and E; 12 values of `q` (±0, 0.25, 0.5, 0.6, 0.7, 0.75, 1, NaN, -1, inf, 5e-324); the
  tracker disabled; empty trackers; seven expiries around the time (date, second and nanosecond before, equal,
  after); forced finished bytes on open and closed rounds; apply errors; signers outside the set, an empty set
  and two-level sets; stake fractions 0.05, NaN, 0 and -1 with zero weights; 40-voter record sets; expired
  entries after the first decided one (0x5b94490 and 0x23489f0 scan the entries before and after the first
  `Some` in two loops; 0x23489f0 inlines the closure into each); round maps and record deques moved into rings
  with spare capacity (cap 3, head 1; the vote add leaves them exactly full).

Controls:
- Negative models (wrong reconstructions; number of scenarios whose executed result rejects each):
  `finished_not_skipped` 1, `expiry_ignored` 2, `expiry_inclusive` 2, `stale_signer_fraction` 48,
  `enabled_ignored` 2, `signer_share_ge` 15, `zero_not_bypassed` 1, `closed_rounds_rescanned` 1,
  `stake_skipped` 23.
- Mutation: every conditional jump of `0x5b94490`, `0x50ee500`, `0x3688520`, dispatcher case 1 of `0x54cae80`
  (B), `0x5b8b5a0` and case 1 of `0x54ca6b0` (C), `0x23489f0` and case 1 of `0x2beecd0` (A), flipped one at a
  time and run on 14 scenarios in its layout (`mutants.tsv`): **146 sites, 137 killed, no reached site
  survives.** The 9 unreached sites are all in `0x3688520`: the B-tree forms of the round map, the record deque
  and the record sets (`0x368857e`, `0x36886f7`, `0x3688868`, `0x36889e6`, `0x3688d3f`, `0x3688d48`,
  `0x3688ded`, `0x3688df6`) and the count overflow check (`0x3688b6d`). A first run with 9 sample scenarios
  left 8 reached survivors (Vec growth past 4 votes, the second-loop expiry compares of `0x23489f0`, the
  ring-split branches of the round map and record deque, the NaN `jp` of the zero bypass); the three
  scenarios above and four more sample scenarios were added for them and now kill all 8.
- Instructions reached: `0x5b94490` / `0x5b8b5a0` 122/141, `0x23489f0` 200/221, `0x50ee500` 168/178,
  `0x3688520` 450/604, `0x3d9bd70` 25/25 (the rest are panic, unwind and the B-tree forms above).

## Implementation and comparison

New module `action_dispatch::l1_vote_recheck`: `set_signer_fraction` (the setter's row stores),
`expired` (the closure's time compare), `decide_tracked` (collection + closure + round scan, on
`BTreeMap<K, TrackedVote>` in key order, with `l1_vote::round_quorum`) and `set_signer_fraction_and_decide`
(selector 1 end to end; the caller applies the returned votes in order and an apply error does not stop the
others). `l1_vote.rs` is not changed. `tests/l1_vote_recheck_115.rs` replays all 603 rows of `oracle.tsv`: it
rebuilds every tracked vote with `VoteKey` keys (and checks that the fixture's storage order is the `VoteKey`
order), runs the model with the executed `q`, time, signer set and enable byte, and compares the decided votes
in order and every finished and pending byte. A second test pins the expiry compare.
`model_mutants.py`: six model mutants (finished not skipped, expiry inclusive, closed rounds rescanned, `q` not
stored, enable byte ignored, round left pending) each fail the replay.

## Results and limitations

- Established: selector 1 (`v`) stores `q` as the signer fraction of every tracked validator L1 vote and as the
  tracker default, then, when the tracker is enabled, decides every unfinished, unexpired vote whose pending
  round now passes both tests, marks it finished and applies it through the same apply the vote handler uses,
  in key order, in all three layouts. With the earlier packets this completes executed coverage of all four
  `SignatureTrackerName` selectors past the setter.
- `exchange::apply_global` still returns `Unsupported` for SetHardPolicy: `Exchange` holds neither the hash-
  signature trackers nor the validator L1 vote tracker, and the vote apply `0x50d3f40` is not modelled end to end.
- No progress gate changes (`identity` stays false); no byte window is added.
- Next question: what the apply `0x50d3f40` does for each vote kind when it is reached from this path (it takes
  `S`, not the handler's reply), or scope the `Exchange` fields that let `apply_global` run SetHardPolicy.
