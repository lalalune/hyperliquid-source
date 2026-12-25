# RE-008: #115 consensus multi-step traces: certificates, votes, block registration, commits, TC-justified blocks, transactions, transaction admission, more than 64 transactions, timeouts, reordering, equivocation, eviction and restart on one persistent state

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `origin/main` `422622deac` (traces A..C); trace D (votes) on `16a103c42a`;
  trace E (block registration) on `9f99720ab7`; trace F (commits) on `5de5e7f0fb`; trace G
  (TC-justified blocks) on `24cd545fdc`; trace H (transactions) on `66a9542745`; trace I
  (transaction admission) on `9b90ede7ff`; trace J (more than 64 transactions) on `e99203bef2`; no
  reference source copied.
- Claim status: observations from interpreting the target bytes with stubbed callees;
  the restart reading (item 6) and the meaning of the seed tag are inferences, and what a
  real node restart loads besides the constructor state is unresolved. Trace H's field names
  (nonce, broadcaster, size word, arrival time) are inferences from how the code uses the
  fields and from the ConsensusError variants 38 and 39 it builds. Trace I's names (actions,
  action kind, weight) are inferences in the same way; the decoder's input format is not
  established (its result is a stub).
- Scope: the multi-step trace item of #3926 for the QC, timeout and certified-hash path.
  Ten traces (412 steps) run on one interpreter memory per trace, so each step starts
  from the state bytes the previous step left. Executed as target code: QC consumption
  `0x2e08750`, the certified-hash check `0x2e1fe30`, the ring search `0x24c5f50`, the FIFO
  upsert `0x2cacdb0` and the 24 map helpers of `RE-008-node115-certified-fifo-emulation`
  (17 of them reached),
  round advancement `0x2e19920` with its date helpers `0x15ed960`, `0x162a9a0` and
  `0x16290d0`, the local timeout `0x2e154e0`, and (trace D) the vote `0x2e07a00` with the
  ring-form helpers of `RE-008-node115-vote-time-emulation`: drift `0x1567ba0` with
  `0x162a290`, time addition `0x1570f30`, vote data `0x59608b0`, ancestor walk `0x2e20b00`,
  block clone `0x2e32e60`, signed vote `0x2786530`, queue push `0x2e223f0` and the pending
  ring search `0x24c5ba0`, and (trace E) block registration `0x2e1da10` (7,468 B,
  node/src/consensus/mempool.rs) with the 13 helpers it and the vote reach on the tree form:
  `0x2383660` (transaction-hash filter, empty here), `0x23b6fe0` with `0x235c5b0` and
  `0x2500990` (sorted ring to BTreeMap), `0x26d97e0` with `0x1cb0890` (tree insertion),
  `0x238f9a0` (tree iteration), `0x243cbb0` (tree search, from the vote), `0x243dd70` with
  `0x26e0f10`, `0x1d64900` and `0x1d4a750` (tree removal) and `0x2e210f0`, and (trace F) the
  commit `0x2e157c0` (16,437 B, node/src/consensus/mempool.rs) with the 22 helpers listed as
  `COMMIT_HELPERS` in `verify.py` (21 reached; the stake-row search `0x57f54e0` is not, because
  the stake sets are empty): committed-block Arc `0x4faffd0` with the block clone `0x4fb4830`,
  Vec growth `0x5962620`, `0x5962540`, `0x5962b60`, the pending-map and transaction pruning
  `0x22bc9a0`, `0x22b3f00`, `0x24c3050`, `0x239ad30`, `0x1d61d30`, `0x1d53d10`, the jailed-set
  difference `0x23168c0`, `0x22bfdb0`, `0x22b3b10`, `0x2387b20`, the heartbeat initialisation
  `0x5a71aa0`, the B-tree step `0x2447f90`, the outbound extension `0x2317460` with
  `0x2827540`, the committed-list drop `0x2328280` and the proposal attempt `0x2e13ea0` (only
  up to its proposer query: commits run in rounds this node does not lead), and (trace G) the
  same functions on TC-justified blocks, which also reach the TC branches of the vote data
  `0x59608b0` and the block clone's TC clone, and (trace H) the same functions on blocks with
  transactions with the 37 helpers listed as `TX_HELPERS` in `verify.py` (36 reached; the tree
  search `0x243cac0` of the nonce map is not, the map stays a ring): the batch check `0x2e1f740`
  with `0x24c87d0` and `0x24c4f90`, the unknown-hash filter `0x2383660`, the vote's second batch
  loop with `0x24c9aa0`, `0x243c7c0`, `0x24c58a0` and the broadcaster check `0x57bbfd0` (slot
  `0x64e8688`), the ancestor walk's set insertion `0x1c89780`, and the commit's batch removal
  (`0x2dcc970`, `0x24dbcf0`), FIFO upserts `0x2cad330` and `0x2cad030` with their map and
  VecDeque helpers (`TX_SLOTS`), the expiry removal `0x24b45f0`, `0x2e1f9b0` with `0x23669d0`
  and `0x2dd4310`, and `0x24c1880` (from `0x2e210f0` once the second map is not empty), and
  (trace I) the transaction admission `0x2e1a120` (5,247 B, node/src/consensus/mempool.rs; callers
  `0x2e0a49d` and `0x2e0a72f` in `0x2e098e0`) with its Keccak-256 (update `0x5cda910`, finalize
  `0x5cdad40`, permutation `0x5cda380`, slots `0x64e0148`, `0x64e0150`, `0x64ecb70`), the size and
  weight pass `0x2e215f0` with the action weight `0x36c5a80` (slot `0x64e4f20`), the action drop
  `0x2309b80`, the first map's insertion `0x2424d90`, `0x2425560` with VecDeque growth `0x24be210`,
  `0x57ff100`, `0x59632d0` (`ADD_TX_HELPERS`; the representation changes `0x234cae0`, `0x247d530`,
  `0x23b39d0`, `0x24fb270`, `0x24252e0` are listed and not reached), then the commit and vote it
  runs on every exit, and (trace J) the 37 functions listed as `J_HELPERS` in `verify.py` (all
  reached): the ring-to-B-tree changes of the first map (`0x23b39d0`), the committed-hash set
  (`0x23b6620`) and the (broadcaster, nonce) map (`0x23a99d0`) with their sorts and bulk builds,
  the tree insertions (`0x26d7800`, `0x26d96c0`, `0x26dd170`) and the first map's tree removal
  (`0x26e06a0` and below), the sort the pruning `0x22bc9a0` reaches once 65 hashes commit, and
  `0x243cac0`, `0x234cae0`, `0x247d530`, `0x24fb270`, which were listed and not reached before. Trace E still sets
  the committed round `+0x380` by a harness step. Excluded: the second map's insertion (a `batch` or
  `txbatch` step writes it; trace I's first-map batches enter through `0x2e1a120`), the
  transaction decoder `0x36abb10` (stubbed), QC, TC, timeout and vote signature checks; the timeout quorum check `0x2e112f0` (a TC step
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

`verify.py --write` regenerates the three TSV files (about 20 s with the controls).

Stubs: `malloc`/`realloc`/`free` (bump arena), the imported `memcpy`/`memmove`, the
conflict diagnostic `0x150b310` (records round, incoming and existing hash), proposer
selection `0x595cb30` (this node leads every third round; for the advance the stub requires
the history argument to equal the word at `state+0x760` at the time of the query; the vote
passes the set round instead), the round event
sink `0x4eca000`, the counter `0x57e7100` (requires its lock byte held), the timer reset
`0x5cf1fc0`, the clock `0x5c842e0`, timeout signing `0x2786260` (records the signed round
and the high QC it carries), TC clone `0x2e30150` (the state's last TC is recorded; a block's TC,
cloned by the block clone `0x2e32e60` in trace G, is byte-copied after checking that its high QC
and signature map are empty trees, and not recorded), TC drop `0x2df8f70`, timeout collection
drop `0x2dfbd90`, and the B-tree drop step `0x2448aa0` (every QC carries an empty
signature map, so it returns None). For the vote, as in `RE-008-node115-vote-time-emulation`:
hashing `0x57e8d40` (a constant digest per input tag: 0 block, 1 vote data), the stake set
`0x595e5c0` (always present), membership `0x4d3e310` (always true), vote signing
`0x1588750`, the lazy read `0x1560a40`, the request helper `0x2e20050` (records reason and
hash, returns no message), the set, justification and error drops, and `memcmp` (GLOB_DAT
slot `0x64dfb50`) as a byte comparison; the per-transaction check `0x2e1f740` must not be
reached. For registration: the unbounded channel send `0x2cedf60` at `state+0x340` (records
the block it carries, which must be the registered one), `Utc::now` `0x1629690`, the event-log
path query `0x1546570` (returns the path-reuse sentinel; the writer at `state+0x218` is set
absent by the harness, so no record is written; the stub records which of the three labels
`register_block`, `store_block unknown tx hashes`, `evicting displaced block` the call site
uses), the block hash `to_string` `0x57e8870` (returns an empty String, records the block) and
the `Once::call` slow path `0x5c87d50` for the lazy static at `0x64f01c0` (Once word
`0x64f01d8`, 3 = incomplete in the image). That Once is never completed in the emulation, so
every step whose walk reaches that exit records `lazy_once`; at runtime only the first would. The shift `shld` at `0x15eda7e` and the byte `lock cmpxchg` sites are decoded
locally as in `RE-008-node115-advance-round-emulation`, and the 32-bit `cvtsi2sd` at
`0x1567bcd` is executed locally as in the vote-time packet (`facts.tsv`, `local_decode`). Any
state byte written outside the named fields (`FIELDS` in `verify.py`; the pending-ring header
`+0x2c0..+0x2e0` only by a `block` step), a held lock, an unexpected panic/slow path/growth
call, or an instruction outside the 171 listed FDEs stops the run; 162 of the 171 are reached.
Registration may write only the pending-map header `+0x2c0..+0x2e0`; the commit may write the
named fields, that header, the committed round `+0x380` and `+0xba8..+0xbc0` (last committed
block time and last commit clock reading), and in traces H and I the two batch-map headers
`+0x280..+0x2c0` and the two FIFOs `+0xb8..+0x158`; an `addtx` step may write what the commit may;
a `batch` or `txbatch` step may write only the map headers and an `allow` step only
`+0x300..+0x318`.

Commit stubs (trace F; the harness supplies the inputs at construction): the gauge lock at
`+0x378` and the histogram lock at `+0xad0` (fresh heap cells), the three gauges `0x57e7100`
under the first (recorded `gauge:<index>:<value>`), the histogram `0x57e73d0` under the second
(`hist:<id>:<seconds>`), the jailed-validator history `0x595c3a0` (returns the same empty set
for every round), the stake set `0x595e5c0` (an empty ring-form set), `Arc::drop_slow` of a
committed block `0x5a8d7c0` and of its transactions `0x5a8b3e0` (recorded), the four
event-log labels at `0x2e16e78` "committed", `0x2e1722e` "committed block sizes",
`0x2e188e4` "dropping txs" and `0x2e18c94` "dropping blocks", and `Utc::now` returns
2026-12-16 00:12:57 (as for registration). The two `cvtsi2sd` of the interval histograms
(`0x2e16a0e`, `0x2e16a6a`) are executed locally like `0x1567bcd`. The proposer stub accepts
the vote's own query (call site `0x2e08507`) also when the commit runs the vote.

Transaction stubs and inputs (trace H): `batch` steps write the two maps of `0x2e1f740` in their
ring form (sorted, from head 0, into a new arena buffer), as `RE-008-node115-vote-time-emulation`
lays them out: first map `state+0x280` (0x78-byte elements: key, a 16-byte prefix holding the
arrival time as a packed date-time, then the 0x48-byte batch value), second map `state+0x2a0`
(0x68-byte elements: key, batch value). A batch value holds an empty action Vec (+0x00..+0x18),
the nonce (+0x18), the broadcaster (+0x20..+0x34), the backing Arc (+0x38; a fresh arena cell with
strong count 1 and the size word at +0x20) and an auxiliary word (+0x40). An `allow` step writes the
first address set of `state+0x300` as one B-tree leaf (keys at +0x8, 20 bytes each, length at
+0xe6). `Arc::drop_slow` of a batch's backing (slot `0x64e4cb8`, `0x5a8e7c0`) is a stub recording the
batch; the histogram lock at `state+0x370` is a harness cell; the 32-bit `cvtsi2sd` at `0x2e17a95`
is executed locally like `0x1567bcd`.

Admission stubs and inputs (trace I): an `addtx` row is label/size/nonce/broadcaster/actions or
label/size/`undecodable`. The harness builds the transaction as an `Arc<Vec<u8>>` (strong, weak,
capacity, pointer, length) holding the label, `/` and `/` padding to `size` bytes, and passes the
20-byte source. The decoder `0x36abb10` (slot `0x64e87f0`) is a stub: it requires the transaction
bytes and writes the Ok form (u16 `0x1a2`, action Vec capacity/pointer/length at +8/+0x10/+0x18,
nonce +0x20, broadcaster +0x28) or a failure (recorded `decode:<label>:ok|err`); actions are 0x168-byte
records with the kind dword at +0, and kind `0x88` carries a Vec of 0x50-byte elements at
+0x18..+0x30 whose length is its weight; only kinds `0x86`, `0x88` and `0xdc` are built. The error
drop `0x2df6730` is recorded. The send `0x2cedf60` is accepted at `state+0x340` with message tag 1
(hash at +1, the transaction Arc at +0x28) and Location `0x6451c00` (node/src/consensus/mempool.rs:338:32;
the registration's send passes Location `0x6451be8`, mempool.rs:809:14, which the verifier
called a vtable before; both are `location` facts). The event-log path query records `add_tx`
with `ok` (`0x2e1a58d`) or `err` (`0x2e1a7f5`) and the record's label, error tag and payload. The
Keccak-256 runs as target code and the harness keys the maps with Python's Keccak-256 of the same
bytes (the `h` column labels resolve through it). A `txbatch` row writes the second map keyed that way.

State start (`construct` steps): the certified FIFO, its limit `100000` and both clocks
(`1970-01-01 00:00:00`, `0xf6401a`) as the constructor `0x2e1b6b0` stores them
(`RE-008-node115-certified-fifo-emulation`, `ctor_*` facts); round 1, last voted round 0,
pacing byte set, a highest QC of round 0 (`g0`), no TC, a tag-0 seed at `+0x78` and an
unset shared cell; the two FIFOs at `state+0xb8` (32-byte hashes, dangling pointer 1) and
`state+0x108` (dangling pointer 8), each with limit 100,000, as the constructor builds them at
`0x2e1bfca..0x2e1c069` and copies them to mempool `+0x00` and `+0x50` at `0x2e1c351..0x2e1c3e9`
(mempool = `state+0xb8`); an empty pending ring (capacity 16 and buffer are harness inputs),
committed and zero-hash rounds 0, and (harness) no open event-log writer (`+0x218` = niche).
Trace B lowers the limit to 3; the node never does, so trace B shows only the order in which
the code evicts.

TC record (corrected with trace G): a `tc` step passes `0x2e19920` a 0x90-byte TC in the layout
`RE-008-node115-block-rules-and-tc-verify` establishes for a block's TC at `+0x18` (high QC
`+0x00..+0x68`, signature map `+0x68`, round `+0x88`), with the state's highest QC as its high QC;
the `last_tc` column and the `clone_tc` effect read the round at `+0x88` (state `+0x8c0`). Before,
the harness wrote the round at `+0x18` followed by filler bytes. The advance and the local timeout
only test the TC's presence and copy it, so rows A..F are byte-identical with either record. The
proposal attempt `0x2e13ea0` reads the TC's high QC round (state `+0x868`, compared with the
highest QC round `+0x750` at `0x2e13ee0`); the filler made it larger than any round, and trace G
reaches that code with a TC held. With the faithful record the rounds are equal and the attempt
stops at its proposer query.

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

Trace E (33 steps) registers every block through `0x2e1da10(out, state+0xb8, &hash, &block)`;
the `al` column holds its result (`ok:<out+1>`, `stale:<round>:<committed>` for tag 1 kind 3,
`not_new` for tag 1 kind 4, `conflict` for tag 2 kind `0x10`), and the new `pending` column
the pending map (form, then label/round in key order) after every step of every trace:

13. The first registration (E02) turns the sorted ring into a B-tree (`0x23b6fe0`; the
    16-element ring buffer, 6,528 bytes, is freed) before inserting, so after any node-made
    insertion the pending map is a tree; the vote reads it there (E04, E09, E21). Trace D's
    harness ring is a form the node's own insertion leaves at once. The block is sent, boxed,
    on the channel at `state+0x340` before it is stored.
14. Refusals in order: round below the committed round (E25, `stale:1:2`), then a pending hash
    (E03), then a pending block of the same round, found by scanning in key order: refused
    unless the round is above the committed round and its certified hash is the incoming one
    (E10 uncertified, E13 certified for another hash, E14, E26 and E32 in or below the
    committed round even though c9x is certified). A refused block's QC is dropped.
15. Displacement: once the QC for round 2 certifies `b2y` (E11), registering it removes `b2`
    (E12, `ok:1`, "evicting displaced block") but keeps `b2`'s child `b3c`; the vote for round
    3 then picks `b3c` and stops at its missing parent with request reason 4 (E16), and only the
    certificate for `b3` lets `b3` displace it (E17, E18). `0x2e210f0` runs after a displacement
    and returns at once because the collection at `state+0x2a0` is empty.
    The [post-displacement batch check](displacement.md) follows this call and exercises a
    populated fallback map in the Rust model.
16. The ancestor walk `0x2e20b00` does not gate registration: a block whose parent was never
    seen (E22) or whose ancestor is missing (E23, E27) is stored and sent; the walk's error exit
    for a missing block forces the lazy static (`lazy_once`) and drops its set, and a walk that
    meets a block below the committed round (E29) drops its set without the Once. A walk that
    ends at the committed round (E28) is complete.

`controls.tsv`: fifty-four single-instruction mutations of the target each change 1 to 288
trace rows: equal-round replacement, hash comparison sense, FIFO trim bound, ring-to-tree
threshold, equal-round staleness, flag clear, local-timeout flag store, last-TC test, and for
the vote the equal-clock pacing pass (K09), the last-voted bound (K10: double votes from
D07), the inclusive 3.5 s bound (K11), the timed-out byte (K12), the strict parent time
order (K13), the ring search result (K14), the recipient round (K15), the advance's
last-voted test at `0x2e19c52` (K16), and for registration the stale bound (K17), the
same-round scan (K18), the certified-hash test (K19), the displacement byte (K20), the
duplicate search result (K21) and the committed-round test of the same-round rule (K22), and
for the commit the two-chain rule (K23), the committed-round bound (K24: F13 commits again),
the pruning bound (K25), the walk's stop bound (K26) and the zero-parent test (K27), and for
TC-justified blocks the two-chain rule removed (K28: G12 commits), registration's round
selection (K29) and the vote data's round selection (K30) and certificate choice (K31), and for
transactions the inclusive size bound (K32: H38 refused), the nonce-map search result (K33),
the broadcaster check's result (K34), the ancestor-set result (K35), the committed-hash index
bound (K36), the commit's batch lookup result (K37), the expiry decision (K38) and the
unknown-hash record test (K39), and for admission the first-map lookup result (K40: 24 rows), the
committed-hash test (K41), the nonce-map result (K42), the broadcaster check's result (K43), the
commit call on the exit (K44), the 5,000,000-byte bound (K45), the weight sum replaced by the last
action's weight (K46: I09 only), `0x2e210f0`'s empty-map test inverted (K47: 16 rows) and the call
of `0x2e1f9b0` after the committed-hash loop removed (K48: H43 only), and for trace J the vote's
tree search result (K49: J83 halts), add_tx's inline committed-set tree search (K50: J78 onwards),
the three ring-to-tree thresholds lowered from 63 to 62 (K51 first map: J66, J67, J77; K52
committed set and K53 nonce map: J77) and the first map's tree-to-ring test removed (K54: J77
halts).
`facts.tsv`: FDE extent, size, distinct executed instructions and SHA-256 of the 171 functions
allowed to run as target code (9 are not reached), the 42 `R_X86_64_RELATIVE` slots the stubs
replace or the executed code reads plus the growth slot, the 8 transaction-path growth slots
(`TX_SLOTS`), the 2 add_tx slots and the 5 trace J slots (`J_SLOTS`; targets executed), and the
local decodes.

Trace F (29 steps) runs `0x2e157c0(state)` as a step; the `al` column holds the exit of the
vote it calls, and the outbound column names each committed block (`0=<label>`):

17. Every exit ends with the vote `0x2e07a00` and the proposal attempt `0x2e13ea0` (F02, F05:
    `proposer:<round>:<history>`); a commit can therefore vote (F08 votes `b2`).
18. Before any commit: a highest QC whose block is not pending (`g0`, F02) and a pending
    block whose parent is not pending (F23) are requested with reason 0 for the missing hash;
    a block whose parent hash is zero (F05, F08) commits nothing and requests nothing.
19. Two-chain commit (F12: QC for `b3` whose parent `b2` is pending): P = `b2` is hashed, the
    walk from P collects `b2`, `b1` (it stops at a zero parent hash, or at a block at or below
    the committed round, F20 stopping at `b2`), the committed round becomes P's round (2),
    the gauges are (count, 0, 0), the records "committed" and "committed block sizes" are
    written, and the blocks are queued oldest first (`1,0=b1,0=b2`).
20. Pruning removes pending blocks whose round is below the new committed round and keeps the
    one at it (F12 removes `b1` and keeps `b2`; F20 removes `b2`, `b3`, `b4` and keeps `b5`),
    one justification drop each, then "dropping blocks"; `0x239ae00` compares with `jb`.
21. The same certificate again (F13, parent round equal to the committed round) commits
    nothing and only runs the pruning pass (`hash:0;drop_set`).
22. After the committed round advanced, the jailed and stake sets of the old and new
    committed rounds are queried (`jailed:2;jailed:5;stake:2;stake:5`), and each committed
    block, oldest first, observes histogram `0x13` (seconds since the previous committed
    block's time, 0 for the first ever) and `0x14` (seconds since the previous commit's clock
    reading); F20 observes 0.05 s for `b3` after `b2`.
23. A missing ancestor aborts the commit (F28: `b8`, `b7` collected, `b6z` missing): the lazy
    static is read, `0x2e20050` runs with reason 2 for `b6z`, the collected committed-block
    Arcs are dropped newest first, and neither the committed round nor the pending map
    changes.

Trace G (30 steps) registers, votes for and commits TC-justified blocks (input `tc<r>/<qh>/<high
parent>[/<extra>]`: TC round r, its high QC of round qh certifying the high parent, and an
optional extra QC certifying the block's parent):

24. A TC-justified block's round is the TC round + 1 in registration (`0x2e1da3e..0x2e1da6a`; G07
    `b4t/4`, G17 `stale:3:4`), in the commit and in the vote data. Its parent is the extra QC's
    block when it has one (G21 `b8x` over `b6`), else the TC's high QC's block (G07 `b4t` over
    `b2`). A duplicate (G08) and a stale (G17) TC-justified block are refused and dropped like
    QC-justified ones.
25. The vote for a TC-justified block (G10, G23) asks for the proposer of TC round + 2 with the
    linking QC's set round (`proposer:5:1`, `proposer:9:5`), and the vote data `0x59608b0` writes
    the linking QC's own round at `+0x38`, not the TC round: `vote:4:2:1` (TC 3, high QC 2) and
    `vote:8:6:5` (TC 7, high QC 5, extra QC 6).
26. Non-consecutive branch (`jne 0x2e1662a` at `0x2e15d4a`): a certified block whose round is not
    its parent's round + 1 commits nothing, hashes nothing and prunes nothing; only the vote and
    the proposal attempt run (G12: `b4t`, round 4, over `b2`, round 2; G26: `b8x`, round 8, over
    `b6`, round 6).
27. Once a QC-justified child is certified, the TC-justified parent commits with its ancestors
    (G16: `0=b1,0=b2,0=b4t`, committed round 4 = TC round 3 + 1, `b1` and `b2` pruned; G29:
    `0=b5,0=b6,0=b8x`, the walk following `b8x`'s extra QC to `b6` and stopping at `b4t`, whose
    round 4 is the committed round; committed round 8, `b4t`, `b5`, `b6` pruned).

Trace H (44 steps) adds transactions (a `batch` row is label/size/aux/nonce/broadcaster, plus the
arrival time in the first map; the column `batches` shows both maps in key order with each backing
Arc's strong count, then `committed:` the FIFO at `state+0xb8` in insertion order, checked equal to
its set at `+0xd8`, and `nonces:` the map at `state+0x128`, checked equal to its FIFO at `+0x108`):

28. Registration does not check transactions: it searches each hash in the committed-hash set
    and the ancestor set and discards both results (`0x2e1e296..0x2e1e5ac`), then `0x2383660`
    collects the hashes `0x2e1f740` finds in neither map; when there are any it writes "store_block
    unknown tx hashes" and still sends and stores the block (H06, H14, H22).
29. The vote's first batch loop requests reason 3 for the candidate's digest at the first hash in
    neither map, before the parent lookup of that block (H10, H24; `tx_missing`).
30. The second batch loop `0x2e080b6..0x2e082ea` runs per candidate hash in this order: the batch
    (found, by loop 1); its (broadcaster, nonce) in `state+0x128` refuses with ConsensusError 39
    `AddTxDuplicateBroadcasterNonce` (H29, `drop_error:39`); `0x57bbfd0` refuses a broadcaster
    outside the set at `state+0x300` with error 38 `TxUnexpectedBroadcaster` (H27); a hash in the
    ancestor set (H42) or among the committed hashes at `state+0xd8` (H31, `t1` re-added with a new
    nonce) refuses without an error; the errors are dropped and the vote returns. The sizes
    `[[batch+0x38]+0x20]` sum to at most 5,000,000: 5,000,001 is refused (H36), 5,000,000 votes
    (H38). Variant numbers follow the 46-variant enum whose order `RE-008-node115-consensus-error-ref-debug`
    matched against `0x5a2c270`.
31. The commit looks up each collected block's hashes; a miss aborts with request reason 1 for P's
    digest, without the lazy static (H19). The gauges are (blocks, transactions, size words):
    `gauge:1:4;gauge:2:1000` (H16), `gauge:1:2;gauge:2:1200` (H43).
32. Every committed hash, newest block first and in block order (`t2,u1,t1,t3` at H16), is removed
    from the first map, observing histogram `0x15` = clock minus the arrival time (clamped at 0:
    4.55 and 10.05 at H16, 0.0 for `u2` arriving after the clock at H21), or else from the second,
    then appended to the committed-hash FIFO (a hash already there, `t1` at H43, is not appended
    again) and to the (broadcaster, nonce) map.
33. Expiry `0x24c3050`: a first-map batch whose arrival is more than 20 s (`.rodata 0x459b70` = 20.0)
    before the clock is dropped unless a pending block carries it: `x1` (arrival 50, clock 100.05)
    is dropped ("dropping txs", gauge 3 = 1, its Arc released), `x3` (arrival 50, carried by `b3`)
    and `x2` (arrival 85) stay (H16).

Trace I (29 steps) admits transactions through `0x2e1a120` (`addtx` rows; the vote, commit and
proposal attempt it runs on every exit are compared as in a `commit` row; `inserted` lists the new
first-map row: arrival, nonce, broadcaster and weight):

34. Order of checks: the transaction hash (Keccak-256 of the bytes) in the first map refuses with
    ConsensusError 35 `AddTxDuplicate` (I04); in the committed-hash set `state+0xd8` with 36
    `AddTxCommitted` and the lazy static (I20); the second map `state+0x2a0` is not consulted
    (I28: `w1`, already in the second map, is admitted). Then `0x2e215f0` refuses more than
    5,000,000 bytes (`cmp $0x4c4b40` at `0x2e21610`, 43 `TxTooLarge`; not traced), and a decode
    failure is 37 `AddTxNotSignedAction` with the decode error dropped (I06). A decoded
    (broadcaster, nonce) in `state+0x128` refuses with 39 carrying the committed hash (I21 `t1`,
    I22 `v2`), and `0x57bbfd0` refuses a broadcaster outside `state+0x300` with 38 carrying the
    broadcaster (I07). Every refusal releases the transaction's Arc (`drop_batch`).
35. Acceptance inserts the hash into the first map with the arrival time = the state clock
    `+0xb9c` (I03 inserts `t1` at `0xfd55ea:100:0`, the packed date-time step I01 set; I26 inserts
    `t7` at the I23 clock `0xfd55ea:125:0`) and sends message tag 1 with the hash and the Arc on the channel at `state+0x340`, so
    the Arc's strong count is 2 and a later expiry (I26, `t4`) releases one reference without
    `Arc::drop_slow`.
36. The batch value is the decoded 0x38 bytes plus the Arc (+0x38) and a weight (+0x40, the word
    trace H called auxiliary): the saturating sum over the actions of `0x36c5a80`, which is
    `max(list length, 1)` for kinds 2, 3, 4 and 14 (offset from `0x86`), a size-derived value for
    kind 24, delegated for 52 and 68, else 1 (I05: 7; I09: `[0x88 of 0, 0x86]` = 1 + 1; I08: 1).
37. Fast path in `0x57bbfd0`: with the config byte `state+0x338` clear, a batch whose actions are
    all kind `0xdc` with `+0x38` equal to `state+0x330` is admitted without either set (I08 `v2`
    from `q`, outside the set), also in the vote's second batch loop (I15).
38. Every exit, accept or refuse, runs the commit `0x2e157c0` (`0x2e1ab9e`); I19 commits `b1`,
    `b2` with four admitted transactions (sizes 200 + 300 + 110 + 120 = 730 = gauge 2, so the size
    word is the byte length) and I26 commits `b3`.
39. `0x2e210f0` (`rdi = state+0xb8`) runs at the end of `0x2e1f9b0`, which `0x2e17b6f` calls after
    the commit's loop over one or more committed hashes (`0x2e173f4` skips both for none), and again
    after the pruning (`0x2e18ce0`, `0x2e18e69`). With a non-empty second map it keeps only the
    batches some pending block carries and drops its own collected set (H43: twice; I28: `w1`
    dropped, its harness Arc released). The trace H set drops the model left out before are these.

Trace J (91 steps) admits 65 transactions `n1..n65` from one broadcaster (nonces 1..65), commits
them in one block and then refuses and votes against the resulting large maps. A change between
the ring and B-tree forms of one of the four transaction maps is recorded as an effect
`form:<map>:tree<height>|ring<capacity>` (the model has no representation, so the Rust test
drops these records with the frees):

40. Ring to B-tree on the 65th insertion. `0x2e1a120` tests the first map's length before inserting
    (`cmpq $0x3f, 0x298(%r15)`; `jbe` keeps the ring at `0x2e1b02e`): after 64 ring admissions
    (J66, ring capacity 64) the 65th (J67) runs `0x23b39d0`, which collects, sorts and bulk-builds
    a height-1 tree of 65 rows (`form:first:tree1`; three 7,680-byte frees, 64 x 0x78). The
    upserts of the committed-hash set (`0x2dbcdb0`, test at `0x2dbceff`) and of the (broadcaster,
    nonce) map (`0x2db54f0`, test at `0x2db5683`) do the same with the same bound: the commit of
    the 65 hashes (J77) turns both into height-1 trees at their 65th insertion.
41. B-tree node layouts (read from the dumps, checked by every view; the inline committed-set
    search in `0x2e1a120` at `0x2e1a3a0..0x2e1a44e` reads the same offsets): first map, 11 32-byte
    keys at `+0x0`, parent `+0x160`, 0x58-byte values from `+0x168`, length u16 `+0x532`, edges
    `+0x538` (leaf 0x538 bytes, internal 0x598); committed-hash set, keys at `+0x0`, length
    `+0x16a`, edges `+0x170`; (broadcaster, nonce) map, 32-byte keys (address, padding, nonce at
    `+0x18`) at `+0x0`, 32-byte hashes from `+0x160`, length `+0x2ca`, edges `+0x2d0`. The header
    keeps the ring's place: niche at `+0x00`, root `+0x08`, height `+0x10`, length `+0x18`.
42. The tree form answers as the ring did: a duplicate of `n65` is found in the tree (J68,
    error 35); the block carrying all 65 hashes is registered (J69) and voted (J70) with every
    hash found in the tree; the commit (J77) reports gauges (2 blocks, 65 transactions, 6,500
    size words) and one histogram `0x15` value per hash; afterwards a committed hash is refused
    through the inline tree search (J78, error 36), a used (broadcaster, nonce) through the tree
    (J79, error 39 carrying `n40`), and in the vote's second batch loop `0x243cac0` refuses `w1`
    (nonce 30, J88, `drop_error:39`) while `n9`, re-added with a new nonce, is refused as committed
    (J90).
43. B-tree back to ring (hysteresis): the first map's removal `0x2dcc970` converts a tree whose
    length falls below 32 back to a ring (`cmpq $0x20, %rax` at `0x2dccbfe` with the niche test at
    `0x2dccbf7`): J77 inserts `m1` into the tree (66 rows) and its commit then removes the 65
    committed rows, during which the map becomes a ring of capacity 31 (`form:first:ring31`); the
    next admission (J80 `m3`) inserts into that ring. The committed-hash set and the
    nonce map, bounded only by their 100,000-entry FIFOs, stay trees. The same 32-row demotion
    test is read statically in another removal of this map type
    (`RE-001-node115-event-removal-2dc9ca0`, length 31 demotes, 32 does not); trace J executes it
    in `0x2dcc970` (K54).

## Implementation and comparison

`src/node115-consensus/tests/multistep_trace.rs` replays all 321 steps through one
`HotStuffVoteState` and one `RoundState` per trace (`process_qc`, `advance_round` with a
`BuiltTimeoutCertificate`, `RoundState::broadcast_local_timeout`, `try_vote` with blocks
built by `PendingBlockHeader::from_block`, `commit_and_vote`, and the clock input) and compares, after every
step, every column above, plus the effect sequence rebuilt from the model's reports
(conflict alert, the proposer queries with the history word, event TC byte and kind, counter
code, timer resets, the signed timeout's round and high QC, the TC clone; for a vote the
exit, the stake, membership and next-leader calls, one block hash per block the walk
visits, the request for a missing parent, the drift f64 by its bits and the vote's block,
QC and set rounds and recipient; for a registration the result, the hash strings, the
eviction record, the walk's exit, the send and the record label; for a commit the requests,
the gauges, records, pruning drops, jailed and stake queries, both histogram values per
committed block (Debug formatting of the f64, equal to Python's repr here), the dropped
committed blocks, then the vote's effects and the proposal attempt's proposer query; and
after every step the
pending map, the committed round and the `batches` column; for an `addtx` row the decode, the
error drop, the send, the record and its error payload, then the commit's effects, and the
inserted row). Only allocator frees are left out. Result: 1 passed.

Model addition: `src/node115-consensus/src/voting/register.rs`,
`HotStuffVoteState::register_block`, reconstructs `0x2e1da10` for QC-justified blocks without
transactions (it panics on transaction hashes rather than guess that path) and returns the
result and the `0x2e20b00` outcome. The older `TwoChainCommitStore::register_block` in
`commit.rs` checks only the stale and duplicate guards; it calls kinds 3 and 4 "tags", which
the trace shows are error kinds at out+8 under result tag 1, and it has no same-round rule.

Model change: `try_vote` now queues `OutboundMessageKind::Vote` (new variant, tag
`0x8000000000000001`) in `RoundState::outbound`, as `0x2e086c7` calls the queue push
`0x2e223f0` on the queue that also holds the timeout messages; before, the vote was only
returned in `VoteEmitted`, which trace D's outbound column (`1,1,2`) shows is incomplete.
`tests/vote_time_vectors.rs` now expects that message wherever the emulated vector queued
one, and `tests/behavior_emulation_vectors.rs` maps the new variant to its tag.

Model addition (trace F): `src/node115-consensus/src/voting/commit_step.rs`,
`HotStuffVoteState::commit_and_vote`, reconstructs `0x2e157c0` for QC-justified blocks without
transactions (it panics on committed transaction hashes) and then runs `try_vote`; it returns
a `CommitOutcome`, the pruned hashes, the previous committed round, the interval values and the
vote outcome. New `HotStuffVoteState` fields `last_committed_block_time` (`+0xba8`) and
`last_commit_clock` (`+0xbb4`); new outbound variant `OutboundMessageKind::CommittedBlock`
(tag `0x8000000000000000`), which `tests/behavior_emulation_vectors.rs` maps to its tag. The
proposal attempt `0x2e13ea0` is not modeled; the test expects only its proposer query and
asserts that no commit step falls in a round this node leads. The older `TwoChainCommitStore`
in `commit.rs` is unchanged.

Model addition (trace G): `voting::vote_data` and `VoteData` reconstruct `0x59608b0` (linking
certificate choice, block round, the certificate's round at `+0x38`, set round, pair, voter).
The trace test now takes the vote message's rounds from it; before, the test wrote the block's
parent round (the TC round for a TC-justified block) for that field, which G10 shows is wrong
for TC-justified blocks. `try_vote` itself is unchanged (it does not build the message). The
commit, registration and `PendingBlockHeader::from_block` needed no change: their TC handling
matches all 30 steps.

Model change (trace H): `HotStuffVoteState` gains `batch_meta` (nonce, broadcaster, first-map
arrival), `committed_order` (the FIFO order of `excluded_batches`), `committed_nonces`
(`state+0x128`) and `allowed_broadcasters` (`state+0x300`). The vote's second batch loop now runs
in the target's order, adding the nonce check (`TryVoteOutcome::DuplicateBroadcasterNonce`) and
the broadcaster check (`TryVoteOutcome::UnexpectedBroadcaster`) before the ancestor and committed
checks; a batch without `batch_meta` skips both (callers that model sizes only). `register_block`
accepts transactions and reports `unknown_tx_hashes`; `commit_and_vote` looks up committed batches
(`CommitOutcome::MissingCommittedBatch`), reports the transaction gauges, the `0x15` ages and the
expired batches, removes committed batches, records hashes and nonces, and expires first-map
batches (`BATCH_EXPIRY_NANOS`). Not modeled: the broadcaster check's second set and action fast
path, FIFO eviction at 100,000, and the set drops named above.

Model addition (trace I): `src/node115-consensus/src/voting/add_tx.rs`, `HotStuffVoteState::add_tx`,
reconstructs `0x2e1a120` on a decoded transaction (`DecodedTx`; the decoder is not reconstructed):
the Keccak-256 (`node115-sponge-permutation`, new path dependency; checked against the empty-string
and `abc` vectors), the check order of item 34, the weight `action_weight` (kinds 24, 52 and 68 and
kinds above 91 panic rather than guess), the fast path (`broadcaster_fast_path`, also used by
`try_vote`'s second loop now), the first-map insertion with the clock as arrival and then
`commit_and_vote`. `BatchMeta` gains `weight` and `fast_path`. `commit_and_vote` now reports the
two `0x2e210f0` passes (`tx_loop_second_map_dropped`, `second_map_dropped`) and removes uncarried
second-map batches; the trace H filter that hid its set drops is removed.

Trace J needed no model change: the model keeps every map as a `BTreeMap`/`BTreeSet`, and all 91
steps match. The test now drops `form:` records with the frees, and a `txbatch` row resets the sent
mark of its hash, because the harness builds a fresh backing Arc (strong count 1) even for a hash
add_tx once sent (J85 re-adds `n9`).

`RoundState::broadcast_local_timeout` was private; it is now public so that a caller can
drive `0x2e154e0` itself, as `0x2e112f0` does. Its body is unchanged.

`rust_controls.py` applies fifty corruptions, and each fails the test at the first step
that exposes it (`rust-controls.log`): a guarded local timeout (A07), keeping the previous TC
on a QC advance (A11), leaving the timed-out flag set (A09), evicting the newest round (B04),
trimming at length equal to the limit (B03), replacing the highest QC on an equal round
(A03), overwriting a certified hash on conflict (A04), an unqueued vote (D04), a vote
again at the last voted round (D07), refusing a clock equal to the earliest vote time (D07),
taking the last candidate of the round (D32), moving the earliest vote time on every QC
advance (D10), ignoring the timed-out flag (D20), and for registration a stale committed round
(E26), storing a duplicate (E03), no displacement by the certified hash (E12), displacement by
an uncertified hash (E10), dropping the committed-round test (E32), removing the displaced
block's descendants (E12) and refusing a block with a missing ancestor (E22), and for the
commit the inverted two-chain rule (F12), committing again at an equal round (F13), pruning
the block at the committed round (F12), walking past the committed round (F20), queueing newest
first (F12), ending the walk at a missing ancestor instead of aborting (F28) and keeping the
first block time for histogram 0x13 (F20), and for trace G dropping the two-chain rule
altogether (G12; undetected before trace G), a TC block's round taken from its high QC (G07),
an ignored extra QC (G23) and the TC round in the vote's certificate-round field (G10), and for
trace H no nonce check (H29), no broadcaster check (H27), an inclusive size bound (H38), no
committed-hash record (H16), expiry of carried batches (H16), a 60 s expiry (H16), oldest-first
processing of committed hashes (H16), no unknown-hash record (H06) and no batch lookup in the
commit (H19), and for trace I no first-map check (I04), no committed-hash check (I20), a
second-map check (I28), no nonce check (I21), no fast path (I08), a weight of 1 per action (I05),
no floor of 1 for an empty list (I09), an arrival without nanoseconds (I19), no second-map
retention (I28) and no `0x2e1f9b0` pass (H43).

## Results and limitations

- 412/412 steps agree with the model on every compared field; 54/54 target mutations and
  50/50 model mutations are detected. No byte-window registration or progress gate change is
  requested; #3926's behavior gate text also asks for malformed certificates and
  authenticated signatures in multi-step traces, which these traces do not cover, and the
  commits here carry no validator-set change. Proposal
  storage is covered for blocks without transactions; proposal admission (`0x2e098e0`, which
  calls `0x2e1da10`) is not executed.
- Stub boundaries: signature maps are empty, so signature-map clone and drop bodies do not
  run; proposer selection, timers, events and the counter are recorded, not executed.
- Vote stubs: stake set and membership always succeed and the hashing stub returns one
  digest per tag, so the vote message's block hash byte is `b0` for every block; the candidate
  is identified by its rounds and the model's chosen header. Blocks carry no transactions.
- Registration stubs: the event log is only recorded by label, the new-block channel is not
  drained, and the trace E committed round is a harness write.
- Commit stubs: the request helper `0x2e20050` returns no message (so no request is queued),
  the jailed and stake sets are equal and empty (no validator-set change, no heartbeat row),
  the gauges and histograms are recorded, not executed, and `Utc::now` is constant, so every
  `0x14` value is 0. The round-below-committed branch (`jne 0x2e19046` at `0x2e16cb8`) is
  modeled from the static code but not traced.
- TC stubs: TCs carry empty signature maps and the `tc` step's TC always carries the state's
  highest QC, so the proposal attempt's adoption of a TC's newer high QC (`0x2e13eed`, the
  signature-map clone `0x24ed2b0`) is not reached; block-rule validation of TC-justified blocks
  (`0x59d6b80`, extra-QC round bounds) is not executed here.
- Transaction stubs: in traces H the batches enter the maps by the harness; in trace I the first
  map is filled by `0x2e1a120` and the second map still by the harness (its own insertion,
  `0x2db2090` from `0x2e1f9b0` among others, is not traced); trace J reaches the tree forms of the
  first map, the committed-hash set and the nonce map, but the second map stays a ring (at most 2
  entries), the trees reach height 1 only, the two FIFO sets never shrink back to rings and the 100,000-entry FIFO eviction is not reached; the decoder is a stub and only action kinds `0x86`, `0x88` and `0xdc` are
  built; `TxTooLarge` (over 5,000,000 bytes) is static only, as the emulation heap is 4 MiB; the
  broadcaster check's second set is not reached; `0x2e1f9b0`'s collector `0x23669d0` returns no
  row; the
  expiry's carried set is exercised only by a block that stays pending (`x3`), so whether blocks
  pruned in the same commit count is not established.
- Next question: what `0x23669d0` selects (a first-map batch whose
  (broadcaster, nonce) is committed, or whose broadcaster leaves `state+0x300`) and where
  `0x2db2090` puts it; the decoder `0x36abb10`; or a TC whose high QC is newer than the highest
  QC through `0x2e13ea0`.
