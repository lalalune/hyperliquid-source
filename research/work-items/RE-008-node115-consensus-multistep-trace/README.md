# RE-008: #115 consensus multi-step traces: certificates, votes, timeouts, reordering, equivocation, eviction and restart on one persistent state

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `origin/main` `422622deac` (traces A..C); trace D (votes) on `16a103c42a`;
  no reference source copied.
- Claim status: observations from interpreting the target bytes with stubbed callees;
  the restart reading (item 6) and the meaning of the seed tag are inferences, and what a
  real node restart loads besides the constructor state is unresolved.
- Scope: the multi-step trace item of #3926 for the QC, timeout and certified-hash path.
  Three traces (105 steps) run on one interpreter memory per trace, so each step starts
  from the state bytes the previous step left. Executed as target code: QC consumption
  `0x2e08750`, the certified-hash check `0x2e1fe30`, the ring search `0x24c5f50`, the FIFO
  upsert `0x2cacdb0` and the 24 map helpers of `RE-008-node115-certified-fifo-emulation`
  (17 of them reached),
  round advancement `0x2e19920` with its date helpers `0x15ed960`, `0x162a9a0` and
  `0x16290d0`, the local timeout `0x2e154e0`, and (trace D) the vote `0x2e07a00` with the
  ring-form helpers of `RE-008-node115-vote-time-emulation`: drift `0x1567ba0` with
  `0x162a290`, time addition `0x1570f30`, vote data `0x59608b0`, ancestor walk `0x2e20b00`,
  block clone `0x2e32e60`, signed vote `0x2786530`, queue push `0x2e223f0` and the pending
  ring search `0x24c5ba0`. Excluded: block insertion and pruning (the harness `block` step
  writes the pending ring directly), commits, blocks with transactions or TC justification,
  QC, timeout and vote signature checks; the timeout quorum check `0x2e112f0` (a TC step
  calls `0x2e19920` directly with a TC, which is the call `0x2e112f0` makes); the constructor
  body; persistence.

## Reproduce

Python 3.12.3, Capstone 5.0.7 (decoder in `tools/x86_115.py`), cargo/rustc 1.95.0, from
the repository root. The binary is only read.

```sh
p=research/work-items/RE-008-node115-consensus-multistep-trace
python3 $p/verify.py             # re-derives facts.tsv, trace.tsv, controls.tsv; fails on drift
python3 $p/rust_controls.py     # Rust corruption controls (restores the model files)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test multistep_trace
python3 -m unittest tests/test_node115_consensus_multistep_trace.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the three TSV files (about 3 s with the controls).

Stubs: `malloc`/`realloc`/`free` (bump arena), the imported `memcpy`/`memmove`, the
conflict diagnostic `0x150b310` (records round, incoming and existing hash), proposer
selection `0x595cb30` (this node leads every third round; for the advance the stub requires
the history argument to equal the word at `state+0x760` at the time of the query; the vote
passes the set round instead), the round event
sink `0x4eca000`, the counter `0x57e7100` (requires its lock byte held), the timer reset
`0x5cf1fc0`, the clock `0x5c842e0`, timeout signing `0x2786260` (records the signed round
and the high QC it carries), TC clone `0x2e30150`, TC drop `0x2df8f70`, timeout collection
drop `0x2dfbd90`, and the B-tree drop step `0x2448aa0` (every QC carries an empty
signature map, so it returns None). For the vote, as in `RE-008-node115-vote-time-emulation`:
hashing `0x57e8d40` (a constant digest per input tag: 0 block, 1 vote data), the stake set
`0x595e5c0` (always present), membership `0x4d3e310` (always true), vote signing
`0x1588750`, the lazy read `0x1560a40`, the request helper `0x2e20050` (records reason and
hash, returns no message), the set, justification and error drops, and `memcmp` (GLOB_DAT
slot `0x64dfb50`) as a byte comparison; the per-transaction check `0x2e1f740` must not be
reached. The shift `shld` at `0x15eda7e` and the byte `lock cmpxchg` sites are decoded
locally as in `RE-008-node115-advance-round-emulation`, and the 32-bit `cvtsi2sd` at
`0x1567bcd` is executed locally as in the vote-time packet (`facts.tsv`, `local_decode`). Any
state byte written outside the named fields (`FIELDS` in `verify.py`; the pending-ring header
`+0x2c0..+0x2e0` only by a `block` step), a held lock, an unexpected panic/slow path/growth
call, or an instruction outside the 43 listed FDEs stops the run; 36 of the 43 are reached.

State start (`construct` steps): the certified FIFO, its limit `100000` and both clocks
(`1970-01-01 00:00:00`, `0xf6401a`) as the constructor `0x2e1b6b0` stores them
(`RE-008-node115-certified-fifo-emulation`, `ctor_*` facts); round 1, last voted round 0,
pacing byte set, a highest QC of round 0 (`g0`), no TC, a tag-0 seed at `+0x78` and an
unset shared cell; an empty pending ring (capacity 16 and buffer are harness inputs),
committed and zero-hash rounds 0. Trace B lowers the limit to 3; the node never does, so
trace B shows only the order in which the code evicts.

## Evidence

`trace.tsv` gives, after each step, the returned AL, round, last voted round, the highest
QC (round, hash label, the `+0x40` history word), whether it was replaced, the FIFO key
order, the certified map (form and rows), the flags word `+0x8d0`, the counter, the last TC,
both timer bytes, the earliest vote time, the shared cell, the outbound queue tags and every
stub effect in order. Findings that need more than one step:

1. Equivocating certificates (A04, A05, A16, A20, B07, C68, C69, C72) are reported against
   the first hash and never stored; the highest QC, the round and the map are unchanged,
   and a later duplicate of the first hash (B09, C67) is equal. Late certificates for older
   rounds (A12, A13, C71) are recorded and queued behind newer ones (FIFO order
   `1,2,6,4,5`) without replacing the highest QC or advancing.
2. `0x2e154e0` has no guard: a second local timeout in the same round (A07) signs and queues
   another `LocalTimeout` (tags `2,2`). Each signed timeout carries the current round and
   the highest QC at that moment (`sign:3:2:b2:1002`, `sign:8:7:b7:1007`).
3. After a TC advance (A09: round 3 to 4, counter code 7, kind 0) the next local timeout
   also queues the last TC (A10: tags `2,2,2,3`, `clone_tc:3`). The next QC advance (A11)
   copies the QC path's None TC over it (`last_tc` none) and clears the flags word. A stale
   TC (A15) only drops the TC.
4. The highest QC is replaced before `0x2e19920` runs: the proposer queries of that advance
   already carry the new QC's `+0x40` word (A01 `proposer:2:1001`, A11 `proposer:7:1006`).
   A QC that skips rounds (A11, 4 to 7; C70, 67 to 81) reports counter code 8.
5. Equivocation memory is bounded by the FIFO: with limit 3, round 1 is evicted at B04, so
   the conflicting `b1x` at B06 is a miss, is stored, and evicts round 3, which makes B08 a
   miss as well; round 4, still held, conflicts at B07.
6. Restart (A17 rebuilds the constructor state; A18 replays the highest QC `b7` as the
   constructor's in-place `0x2e08750` call at `0x2e1cf53` does): the certified map holds
   only round 7, so the pre-restart conflict `b2x` for round 2 (A19) is a miss and is stored,
   while `b7x` (A20) conflicts. Which QC the constructor receives, and whether a real
   restart reloads certified hashes elsewhere, is not established here.
7. The 65th certified round (C65) moves the map from the ring to a height-1 B-tree (two
   2,560-byte frees); duplicate, conflicting and late certificates resolve the
   same way in the tree form (C67..C72).

Trace D (51 steps) adds votes. Blocks enter the pending ring through the harness, each
justified by a QC for its parent (block round = QC round + 1, set round = QC round - 1), and
the `al` column holds the exit of `0x2e07a00` (its `EXITS` labels):

8. One vote per round. D04 votes for `b1` (last voted 1, earliest vote time clock + 0.05 s,
   message tag 1 queued, recipient the proposer of round 2). Repeating the vote at the same
   clock stops at the pacing gate (D05); once the clock reaches the earliest vote time the
   last-voted gate stops it (D07), and a conflicting proposal `b1y` for the same round
   (D08) is refused the same way (D09).
9. The QC for the voted round leaves the earliest vote time (D10: `0x2e19c4b` compares the
   certificate round with `+0xae8`, `je 0x2e19da1`), so `b2` is voted at once (D12); a QC
   for a round this node did not vote in moves it to clock + 0.05 s (D39). A clock moved
   back below it stops the vote at the pacing gate (D44).
10. Timeouts: a local timeout after the vote queues behind it (D15, outbound `1,1,2`); a
    local timeout before the vote makes the vote stop at the timed-out byte after the walk,
    stake and membership (D20, `lazy`). After the TC advance (D21) the round-3 proposal is
    stale (D22, `no_block`); the late QC for round 3 replaces the highest QC without
    advancing (D23), and `b4` is voted over the four-block chain (D26: one block hash per
    block, then the genesis bound).
11. Candidate choice: the scan takes the first block of the round in key order and does not
    try another. `b5` (same time as its parent, D30 `time_order`) does not block `b5ok`,
    whose key is lower (D32 votes); `a6`, whose parent `b5x` is not pending and whose key is
    lowest, stops the vote with request reason 4 both alone (D36) and with a valid `b6`
    present (D38). Round 6 gets no vote from this node; `b6` is certified without it (D39).
12. Drift: 3.500000001 s in the past (D42) and in the future (D50) are refused after
    stake and membership; exactly 3.5 s votes (D46).

`controls.tsv`: sixteen single-instruction mutations of the target each change 2 to 137
trace rows: equal-round replacement, hash comparison sense, FIFO trim bound, ring-to-tree
threshold, equal-round staleness, flag clear, local-timeout flag store, last-TC test, and for
the vote the equal-clock pacing pass (K09), the last-voted bound (K10: double votes from
D07), the inclusive 3.5 s bound (K11), the timed-out byte (K12), the strict parent time
order (K13), the ring search result (K14), the recipient round (K15) and the advance's
last-voted test at `0x2e19c52` (K16).
`facts.tsv`: FDE extent, size, distinct executed instructions and SHA-256 of the 43 functions
allowed to run as target code (7 of the FIFO helpers are not reached), the 23
`R_X86_64_RELATIVE` slots the stubs replace plus the growth slot, and the local decodes.

## Implementation and comparison

`src/node115-consensus/tests/multistep_trace.rs` replays all 156 steps through one
`HotStuffVoteState` and one `RoundState` per trace (`process_qc`, `advance_round` with a
`BuiltTimeoutCertificate`, `RoundState::broadcast_local_timeout`, `try_vote` with blocks
built by `PendingBlockHeader::from_block`, and the clock input) and compares, after every
step, every column above, plus the effect sequence rebuilt from the model's reports
(conflict alert, the proposer queries with the history word, event TC byte and kind, counter
code, timer resets, the signed timeout's round and high QC, the TC clone; for a vote the
exit, the stake, membership and next-leader calls, one block hash per block the walk
visits, the request for a missing parent, the drift f64 by its bits and the vote's block,
QC and set rounds and recipient). Only allocator frees from the representation change are
left out. Result: 1 passed.

Model change: `try_vote` now queues `OutboundMessageKind::Vote` (new variant, tag
`0x8000000000000001`) in `RoundState::outbound`, as `0x2e086c7` calls the queue push
`0x2e223f0` on the queue that also holds the timeout messages; before, the vote was only
returned in `VoteEmitted`, which trace D's outbound column (`1,1,2`) shows is incomplete.
`tests/vote_time_vectors.rs` now expects that message wherever the emulated vector queued
one, and `tests/behavior_emulation_vectors.rs` maps the new variant to its tag.

`RoundState::broadcast_local_timeout` was private; it is now public so that a caller can
drive `0x2e154e0` itself, as `0x2e112f0` does. Its body is unchanged.

`rust_controls.py` applies thirteen corruptions, and each fails the test at the first step
that exposes it (`rust-controls.log`): a guarded local timeout (A07), keeping the previous TC
on a QC advance (A11), leaving the timed-out flag set (A09), evicting the newest round (B04),
trimming at length equal to the limit (B03), replacing the highest QC on an equal round
(A03), overwriting a certified hash on conflict (A04), an unqueued vote (D04), a vote
again at the last voted round (D07), refusing a clock equal to the earliest vote time (D07),
taking the last candidate of the round (D32), moving the earliest vote time on every QC
advance (D10) and ignoring the timed-out flag (D20).

## Results and limitations

- 156/156 steps agree with the model on every compared field; 16/16 target mutations and
  13/13 model mutations are detected. No byte-window registration or progress gate change is
  requested; #3926's behavior gate text also asks for proposal handling, commits, malformed
  certificates and authenticated signatures in multi-step traces, which these traces do not
  cover (blocks reach the pending ring through the harness, not `0x2e1da10`).
- Stub boundaries: signature maps are empty, so signature-map clone and drop bodies do not
  run; proposer selection, timers, events and the counter are recorded, not executed.
- Vote stubs: stake set and membership always succeed and the hashing stub returns one
  digest per tag, so the vote message's block hash byte is `b0` for every block; the candidate
  is identified by its rounds and the model's chosen header. Blocks carry no transactions.
- Next question: drive block insertion (`0x2e1da10` register_block) and pruning on the same
  state, so proposals and commits enter the trace as target code rather than harness writes.
