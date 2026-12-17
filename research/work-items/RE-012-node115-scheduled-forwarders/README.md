# RE-012 — Timestamped workers in node/src/channel.rs

Component `node-runtime`. Sole target Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`.
Numbers referring to the ELF are hexadecimal VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [channel.rs](../../../src/node-runtime/src/channel.rs)
implements the three worker roles, optional task naming and the shared
receive, wait and forward loop. [lib.rs](../../../src/node-runtime/src/lib.rs)
exports it. [aux.rs](../../../src/node-runtime/src/aux.rs) keeps the
previous two-queue utility for API compatibility. The [older attribution](../RE-012-node115-aux-channel-sampler-utils/)
of these workers to biased priority selection is contradicted by
the retained head, timer poll and single receiver at each site.

Test results and runtime logs: [Rust tests](../../../src/node-runtime/tests/scheduled_channels.rs)
exercise repeated suspension, terminal delivery, cancellation, a
leap second and the actual optional launch helper. [Validation](validation.txt)
includes both final builds, the earlier six timing differences, focused
suites and the status of the broader repository checks. Only independent
Rust programs run. The target is read as data. No public networking,
captured execution, credentials, chain actions or hosted CI.

## Observations

The [two boxed futures](../RE-008-lu-unfold-channel-115/),
[first forwarding loop](../RE-001-node115-timestamped-channel-forwarding/)
and [third worker's arithmetic](../RE-001-node115-scheduled-channel-due-time/)
give the starting points. [Static checks](verify.py) bind the three
descriptor loads and launch calls, both inlined and separate send paths,
task sizes and source locations to the target.

| Builder | Task descriptor | Poll | Label | Optional task name |
| --- | --- | --- | --- | --- |
| 2e06e40 | 6451ad8 | 2e071c0 | client block or tx | client block or tx_forwarder |
| 2e06ac0 | 6451ab8 | 2e075f0 | node_stream_connection | absent |
| 5a7c7d0 | 64b8c40 | 5a71040 | external_tx_forwarder | external_tx_forwarder_forwarder |

* 2af0b57 and 2cbc15c supply flag one. 2ace102 and 2ad211e
  supply zero. Both builders test the low byte before suffix formatting.
  At 5a7c7f1 the third builder stores the 21-byte slice at 93b71a
  in stack slots +68 and +70. 5a7cb4e supplies this same slice to
  the suffix template at 434b16. 5a7cc5c selects 64b8c40 and
  5a7cc6c passes the boxed task to 15d6ef0. The later handoffs
  at 5a7cf8c and 5a7d062 belong to other workers.
* The 5000 argument goes to sender metadata, for example through
  R12 to +20 at 2cef63b. The observed unbounded senders at 2ced920
  and 2cee110 increment the separate count before checking the
  shared permit word. On closure they discard the payload and undo
  the increment. They return 5 for the enqueue path and 0 on closure.
  The third worker inlines this sequence at 5a711b5..5a71261 and
  5a714d4..5a71518. No 5000 admission check occurs in these sends.
* A ready item supplies twelve bytes of calendar time and either
  sixteen or eight payload bytes. The workers decrement the input
  count, retain the payload, then sample the clock. Outer state 3
  resumes receiving. State 4 resumes the current wait. A pending
  wait does not sample the clock again or inspect another item.
  Closed input and failed delivery end the loop, releasing the
  receiver before the sender. The Rust API takes a boolean delivery
  result corresponding to the [metered channel](../../../src/net-utils/src/channel.rs).
* The signed calendar day is compared first, followed by two unsigned
  words. Earlier timestamps supply zero directly. Equality and later
  times invoke 162a290. 2e0747d, 2e0788c and 5a71474 normalize
  a negative second count with positive fractional remainder before
  separately converting the two signed values to binary64. MAXSD
  floors the result at zero. Valid calendar differences stay finite.
  Both signed zeros bypass the nested wait. The nonzero path at
  2d4f8b0 or 5a2f760 rounds to seconds and nanoseconds before
  the timer constructor at 5cf2150. Polling goes to 5cf2d30.
* The leap-second input 2016-12-31T23:59:60.5 and the next midnight
  distinguish the signed floor from absolute separation. 162a290
  returns -1 second and +500000000 ns. Normalization produces
  0 seconds and -500000000 ns. The signed dword conversion is
  F2 0F 2A CE. An early evaluator treated this operand as unsigned.
  After correcting its width, the Rust absolute difference still
  waited 500 ms. The final implementation takes the signed difference
  and clamps before passing it to the existing base timer.

## Reproduction

Run from the repository root with two unused output paths.

```sh
p=research/work-items/RE-012-node115-scheduled-forwarders
bash "$p/build.sh" build88
bash "$p/build.sh" build89
python3 -B "$p/verify.py" work/runtime-gossip-115/build{88,89}
```

[Input rows](cases.tsv) give worker number in table order from zero,
one-based failed send number (zero means none), pending polls before
EOF, then a field per item with pending receives, pending waits,
deadline and sampled clock. [Target](target.tsv) and [Rust](rust.tsv)
events use r for receive pending, R for received, E for EOF, N for
sample, W for timer construction with seconds and nine fractional
digits, t for timer pending, T for completion, S with the item number
for send and P for worker pending.

Both builds agree on all 599 schedules and 23,928 output bytes.
[The comparison driver](driver.rs) also runs a paused Tokio clock
through two real metered channels. It places a one-second item
before 5,001 already due items, checks for no delivery through
999 ms, then checks all 5,002 deliveries and final closure.
[Records](records.json) retain instruction visits, FDE hashes,
bindings, 19 changed-instruction results and the count of injected
sender results. All 256 raw values at both separate send sites
were tested. Only 5 permits the next receive.

## Limits

[The evaluator](replay.py) follows the selected worker paths,
timestamp difference, wait adapters and conversion to timer arguments.
It supplies clock, queue, timer and destructor outcomes. The third
worker's inline TLS and receive section is abstracted at 5a712a1.
Atomic operations assume one uncontended execution. The tests
compare effects and payload order, without claiming the original
application payload types, cancellation destructor graph, concurrent
races, cooperative scheduling, actual production wiring or binary
identity. No worker bytes or component milestones are credited.
