# RE-008 · Four instances of the event handler 0x2e098e0 agree on one chain

- Component ID: `consensus`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none known; the Rust is independently written
- Claim status: behavior of the listed runs, by executing the target's bytes in the repository's
  x86-64 interpreter. No byte identity is claimed and no gate changes. This is no proof that the
  protocol is safe.

## What is run

The earlier packets on this handler feed one state with events that the harness writes. Here four
states, validators 0 to 3, get each other's messages. `verify.py` delivers what the target's handlers
put into their outbound queues: blocks, votes, timeouts and timeout certificates. A broadcast reaches its
sender too. The target also decides who proposes (`0x595cb30`, from each node's own stake and jail
histories), whether a node leads the first round (`0x2e1b5a0`) and which messages a node may send
(`0x2317b10`). The harness makes only the following:

- transactions from clients, which every node gets;
- the timers, with the periods of the state (3.9 s for a round, 1.1 s for an empty block) and a vote
  tick every 0.1 s, as RE-008-node115-consensus-event-loop found; the loops start up to 0.1 s apart;
- the answer to a block request, from the blocks of a peer that has them (the serving side of the
  target is not covered);
- the execution state after each commit;
- what a faulty network or validator does.

| Network | What happens | Committed blocks |
| --- | --- | --- |
| `steady` | transactions, then none | 9 |
| `crash` | validator 2 is cut off from 0.5 s to 9.5 s | 7, all four nodes |
| `split` | 0 and 1 do not reach 2 and 3 from 0.5 s to 24 s | 5 |
| `two_blocks` | validator 3 signs two blocks in each of its rounds | 10, none of them its own |
| `stakes` | validator 3 loses its stake and gets it again; 2 is cut off from 0.8 s to 5.5 s | 14 |
| `jail` | validator 3 is jailed and let out | 12 or 13 |
| `lossy1` to `lossy3` | 5 to 20 % of the messages are lost, delays up to 1 s | 11, 4, 3 at most |

`trace.tsv` has the 6,436 events with the 36 columns of
RE-008-node115-consensus-validator-history-trace and `dropped`, the messages that the filter removed. 4,065
of the 4,164 vote ticks do nothing; such a row has a single `=`, and the Rust test requires that nothing changed.
`crash@2` is validator 2 in `crash`. `commits.tsv` lists what each validator committed. `verify.py` requires that no two validators commit different blocks
at the same place, and that each committed block extends the one before.

The test `target_four_node_run_matches` runs one `ConsensusMachine` per validator and compares every
column after every event. It also requires that each message was sent before by one of the Rust
machines, so the Rust cluster produces the run itself.

## Observations

1. The validators agree in all networks. During `split` no node commits, apart from at most one block
   whose certificate was under way.
2. A validator that was cut off stays in its old round until a message with a newer certificate comes. In
   `crash` that is a peer's timeout for round 9. It then asks for block p8, gets the chain above its
   committed round, and commits the same blocks.
3. Two blocks in one round split the votes. Neither is certified, the round ends in timeouts after 3.9 s,
   and the next leader builds on the block before.
4. Correction to the Rust in the first version of this run, found by `split@1`: the cleanup at the end of a
   commit also runs when the highest QC only confirms the last committed block again. First-map transactions that are
   more than 20 s old and in no pending block (`0x24c3050`) go then too. The Rust dropped them only in
   a commit that moves the committed round, so they stayed as long as nothing committed.
5. A validator without stake at the round of its highest QC sends no timeout: `stakes@3` signs one for round
   2310 when its timer ends, and the filter drops it. Its own handler does not see it either. The others go
   on once validator 2 is back.
6. Correction to the Rust: the proposer of the next round is looked up at the validator-set round of the
   highest QC (state `+0x760`), not at the new round. `advance_round` had no such argument. With the new
   round instead, the Rust starts the wrong timers from `stakes@3` at 100.479 s on.
7. Correction to the first version of this run: it fired the vote timer once, at the earliest vote time, and
   took round modulo 4 as the proposer. Now 85 ticks send a message. The chains of `steady`, `stakes` and
   `jail` have other lengths than before, also because these runs changed.

## Controls

`controls.tsv`: six changes of target bytes. Five change `commits.tsv`. With a third of the stake as quorum
(`0x4d3e2ee`; the state's validator share at 0.4 instead of 0.6) blocks are committed during `split`, still
in one chain. With the two-chain rule (`0x2e15d4a`) removed as well, validators 0 and 1 commit p3 where 2 and 3
commit p6, and the agreement check fails. If jail counts at once for the proposer (`0x595c565`), `jail` has
another chain. Without the filter (`0x2317b64`) `stakes` keeps its chain, but validator 3 sends its timeout.

In the first version of this run three single changes left the chains of `crash`, `split` or `two_blocks` as they
were: the two-chain rule removed, a second vote in a round (`0x2e07a75`) and a second block of a round
(`0x2e0ed62`). That was not repeated. These runs therefore do not test those rules on their own;
RE-008-node115-consensus-multistep-trace and RE-008-node115-consensus-event-trace do.

40 more lossy networks (seeds 10 to 49, 28,893 events) agree too, and the Rust matches them. That run is not
retained.

## Not covered

- The stand-ins of RE-008-node115-consensus-validator-history-trace: block digest, signature recovery and
  signing (no key is used), the transaction decoder, timers, channel, logs, heartbeat reports.
- The proposer choice runs as target code, with two stand-ins: `fma`, computed exactly, and the
  histogram of its duration (`0x595db21..0x595dc1c`), which is skipped. The same question on the same histories
  is answered from a cache. Its third set (`+0x7f8`) is empty in all runs.
- The loop itself is not run here. Its order at one instant is random in the target; the 10 s tick for
  heartbeats is left out. The clock is the same for all nodes.
- `functions.tsv` lists the executed functions that the earlier packets on this handler do not list.

## Reproduce

```
python3 research/work-items/RE-008-node115-consensus-four-node-run/verify.py
python3 research/work-items/RE-008-node115-consensus-four-node-run/verify.py --show crash
cd src/node115-consensus && cargo test --offline --locked --test event_trace
```
