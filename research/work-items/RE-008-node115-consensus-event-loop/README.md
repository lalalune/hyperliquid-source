# RE-008 · The event loop around the consensus handler: vote timer and own messages

- Component ID: `consensus`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none known; the Rust is independently written
- Claim status: behavior of the listed runs, by executing the target's bytes in the repository's
  x86-64 interpreter, and instruction bytes for the route of own messages. No byte identity is claimed and
  no gate changes.

RE-008-node115-consensus-four-node-run left two questions open: how the loop sets the vote timer, and
whether a node gets its own broadcasts.

## What is run

`verify.py` executes the loop's poll function `0x2af77f0` with its selector `0x2cdca20` and the
periodic timer `0x2cf08b0` on a clock of its own. The handler, the sleeps, the clock,
the proposer question, the proposal attempt and the channels are stand-ins that record their calls.
It also executes the filter `0x2317b10` on one message of each kind.

| Run | What happens |
| --- | --- |
| `idle` | no messages for 20.1 s; the node proposes the first round |
| `busy` | the handler takes 30 ms |
| `messages` | one message in each of the five receivers |

## Findings

1. Event 4, the vote timer, is a tick every 0.1 s (`0x2af7add`, bits `0x3fb9999999999999`). It does not depend
   on the earliest vote time. The handler compares that time itself when the tick comes. So the first
   vote after the earliest vote time can be up to 0.1 s late, unless another event comes first.
2. Event 5 is a tick every 10 s (`0x2af7a71`). It checks the validators' heartbeats.
3. A period begins when the loop waits again after the last tick. With a handler that takes 30 ms the ticks
   are 130 ms apart.
4. Before the first event the loop starts the round's timer, asks whether the node proposes the first
   round (`0x2e1b5a0`), starts the 1.1 s timer if so, and tries to propose (`0x2e13ea0`).
5. The selector's arms are the events: forwarded message 0, execution state 1, round timer 2, proposer timer 3,
   tick 4, tick 5, and three receivers 6 to 8.
6. After each event `0x2317b10` drops every message for which this node has no stake
   (`0x2e11140`). `filter.tsv` has the round at which each kind is judged. Committed blocks (tag 0) and block
   requests (tag 7) always stay. The order is kept.
7. A node's own messages come back to it as event 0. `wires.tsv` has the 14 instructions of the route: both
   router functions push the message on the local sender, which is the sender of `in msg`; the forwarder
   passes everything on; its receiver is arm 0.

The routing and the forwarder are described in RE-001-node115-consensus-local-delivery,
RE-008-node115-server-queues, RE-012-i3911-b-forward and RE-012-i3911-forward-start, the periodic
timer in RE-001-foundation-ticker-2cf08b0. This packet connects them.

## Rust

`src/node115-consensus/src/event_loop.rs` has the four timers and the filter. Its unit test compares the
times of `idle` and `busy` with `schedule.tsv`. The filter runs in `target_four_node_run_matches`.

## Controls

`controls.tsv`: seven changes of target bytes, each changes a record.

## Not covered

- The target starts with a random arm at each wait. The run uses one fixed start, so the order of two events
  that are ready at the same time is not a finding.
- What event 5 does with validators that do not answer. The status ticker (60 s) only appears as a call.
- `lock xadd` at `0x2af8615` and tokio's budget check are done by the harness.
- The route in finding 7 is read, not executed in one run.

## Reproduce

```
python3 research/work-items/RE-008-node115-consensus-event-loop/verify.py
cd src/node115-consensus && cargo test --offline --locked --lib event_loop
```
