# RE-008 · Execution states and changing validator sets through the event handler 0x2e098e0

- Component ID: `consensus`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none known; the Rust is independently written
- Claim status: behavior of the listed events, by executing the target's bytes in the repository's
  x86-64 interpreter. No byte identity is claimed and no gate changes.

## What is compared

`verify.py` calls the handler on whole events, on one state per trace, like
RE-008-node115-consensus-event-trace and RE-008-node115-consensus-sync-event-trace, whose harness it
extends. New is the event with table index 1 (arm `0x2e09c52`), the 0xb0-byte record of the execution
layer. The target's own histories now answer every question about stake and jail; in the earlier
packets a stand-in gave one fixed set.

`trace.tsv` has 1,567 events in 14 traces: four written by hand and ten from fixed seeds. Six columns
are added: the last round that made a heartbeat due, the execution round, the round of the stored
record, the stake and jail rows, the broadcaster policy. The test
`target_validator_history_trace_matches` replays the file on `ConsensusMachine` and compares every
column after every event.

Event `execution 2110 2102:3,2105: 2101:01234,2108:^01234/0123 p r -`: round 2110; from round 2102 on
signer 3 is jailed, from 2105 on nobody; stake rows, where `^` gives the next signer stake 100
instead of 25 and `/0123` lists the validators that the quorum counts; first broadcaster set p, second
r, no fast-path word.

## Observations

Record: jail rows `+0x0` (0x20 bytes each), stake rows `+0x18` (0x40 bytes), broadcaster policy
`+0x50..+0x89`, round `+0x90`. State: stake rows `+0x788`, base `+0x7a8`, jail rows `+0x7b0`, base
`+0x7d0`, execution round `+0x7e8`.

1. The first row of a round stays; a later record cannot replace it (`0x5acfd40`, `0x5ad0110`). Then the
   oldest rows go until 30 are left. A round below the oldest row is error 0x28 for blocks, votes and
   certificates.
2. The execution round never falls (`0x2e09cde`). The record itself is stored even if it is older.
3. A new broadcaster policy sorts the waiting transactions again (`0x57bbd90`, `0x2e1f9b0`). Those it
   refuses move to the second map, which keeps only what a pending block carries. Nothing moves back.
4. A heartbeat is due if the last one was in another ten rounds (`0x2e09d3c`), this node has stake at the
   looked-up round, and the highest QC is at most 1,000 rounds above the reported round (`0x2e0aa96`;
   otherwise the line "Not sending heartbeat because execution round is far behind qc"). Only then
   is the round noted (`0x2e0adb6`).
5. The event ends there: no commit, vote, proposal or sweep of the request book.
6. A commit compares the rows of its old and new committed round (`0x2e16677`). Whoever leaves jail or
   appears in the stake set gets the current round in the map at `+0x988` (`0x2e17fc2`) and new
   heartbeat rows (`0x5a71aa0`). Who is jailed or leaves is not touched here. Before this packet the
   Rust did not do this.

A row takes effect 200 rounds after its number once the asked round is 2,000 above the base; below that
the base row answers (`0x595e5c0`, `0x595c3a0`). The traces therefore start with a timeout certificate
for round 2300.

## Controls

- `controls.tsv`: 12 changed target byte sequences, each changes its trace.
- `model-controls.tsv`: 13 edits of the Rust, each fails the replay.
- 29,579 more events from the seeds 100 to 299 match too. That run is not retained; eight of its traces
  ended early because the harness ran out of memory.

## Not covered

- Stand-ins, not target code: the block digest, signature recovery (`0x1536a90`; it returns the signer that
  the label names, no key is used), signing, the proposer lookup (`0x595cb30`; round modulo 4 for
  signers 0 to 3, so stake and jail do not change the leaders), the transaction decoder, timers,
  channel, logs, and the parallel pass over the rows of a timeout certificate.
- The interpreter is stopped at `0x2e0ae03`, where the status report of a due heartbeat begins, and goes
  on at `0x2e0e320`. The report and its message are not run. `0x5a71aa0` is a stand-in too.
- The warning for a round beyond both horizons is dropped and its counter (`+0x7f0`) is not compared.
- The policy comparison includes the fast-path word when its flag is off (`0x57bbdb0`). This is read
  from the code; no trace has it, and the Rust does not keep the word then.
- The bytes `+0x30..+0x50` and `+0x98..+0xb0` of the record are stored and not explained.
- The rows are written in the ring form with sets of up to 11 keys in one leaf; one record with 70 rows
  takes both histories through their tree form.

## Reproduce

```
python3 research/work-items/RE-008-node115-consensus-validator-history-trace/verify.py
cd src/node115-consensus && cargo test --offline --locked --test event_trace
python3 research/work-items/RE-008-node115-consensus-validator-history-trace/model_controls.py work/target
```
