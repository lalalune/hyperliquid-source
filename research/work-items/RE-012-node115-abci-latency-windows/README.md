# RE-012 — Which wall times feed the ABCI observers and the block timing log?

Component `node-runtime`, Linux x86-64 node #115,
`artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses and offsets below are hexadecimal with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [latency.rs](../../../src/node-runtime/src/stream_msg/latency.rs)
implements the two timing stages, a six-field JSON record and flush of an
active RecordWriter. [stream_msg.rs](../../../src/node-runtime/src/stream_msg.rs)
retains the start time separately from the older millisecond history.
[Tests](../../../src/node-runtime/tests/abci_latency.rs) check first, repeated,
backward and interrupted samples and read a flushed file before writer drop.

Test results and runtime logs: [validation.txt](validation.txt) records both
offline builds and comparisons, the Rust suites, focused tests and failures
in the concurrent working tree. [cases.tsv](cases.tsv) preserves synthetic
inputs, actual Rust observation bits and JSON, and interpreted target events.
[records.json](records.json) retains the target ranges, raw bytes, references,
FDE digests and first distinguishing inputs for each corruption. No captured
artifact execution, keys, chain operations or external connections.

## Observations

The inline interval path 5a6e868..5a6e918 follows a clock read at 5a6e85f.
The timestamp at rsp+60 replaces the timestamp at rsp+d48 (sampler+7d0)
after the observer call. A zero date word skips that call. Otherwise
the old start is subtracted from the new one, signed seconds and signed
nanoseconds are converted separately, and the sample is clamped to [0,60].
The count is one. Slot 64e1010 resolves to 1547530 and the location
at 64a3648 names node/src/abci_latency_sampler.rs:60:41.

Calls at 54446aa, 59ecfcf and 5a6f9ab all pass one in edx via 64ebbc0
to 51c9a70..51c9cad. This function obtains the finish clock even when the
start is absent. With a start and the flag set it observes start minus
block time at +260, or zero for a future block. The delay has no 60-second
cap. At +4c0 it observes finish minus start clamped to [0,60]. The start
survives both calls. The 56-byte handoff at 51c9c63 retains the nonnegative
apply duration before the cap, the three descriptor words and both original
timestamps. These calls extend the [handoff evidence](../RE-001-node115-latency-record-handoff/).
The verifier reruns the existing static projection on the pinned input.

4e3d2c0 receives sampler+720 and the finish time. Its call to 50e6e50
leads to a 128-byte initial buffer and 51c9fd0, which writes the ordered
keys in records.json. The two timestamps go through the Debug formatter
at 57a6f10 with a literal T between date and time. The float goes via
520a0e0, 5077c80 and 56187a0. The writer appends LF at 50e6f4b before
calling 14c37f0. After handoff the finish path checks the absent-writer
sentinel at +768. For an active writer it calls 14c3950 and 1533e80
and releases any returned error via 14c4d00.

## Comparison and limits

Run from the repository root in two clean work directories.

```sh
for n in 51 52
do
    CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm bash research/work-items/RE-012-node115-abci-latency-windows/build.sh work/runtime-gossip-115/build$n
done
python3 -B research/work-items/RE-012-node115-abci-latency-windows/verify.py work/runtime-gossip-115/build{51,52}/abci_latency
```

The existing BOLE scalar evaluator stops on the one-operand signed IMUL
at 162a39a and assumes a 64-bit signed source for three dword CVTSI2SD
instructions. [replay.py](replay.py) binds just that verified opcode
and those three width-checked sites locally. It interprets the interval
slice, the finish FDE and the reachable timestamp subtraction path
starting at 162a290. Synthetic hooks supply the clock, inspect observer
and writer operands and simulate flush success and failure. The Rust
client emits the actual JSON for ordered field, value and floating-point
bit checks. The target JSON formatter and I/O are traced statically.
Exact target JSON spelling and filesystem behavior remain open.

The 1,243 fixtures include leap seconds, day boundaries, negative deltas
and adjacent nanoseconds around 60 seconds. They produce 1,205 intervals,
746 delays and 1,241 apply records, including 389 uncapped durations above
60 seconds. All 16 one-byte controls change a result or violate a checked
operand, order or state invariant. The false delay flag is a branch
control. All three identified callers request the delay. The public API
accepts the clock, observer callback and selected writer. Observer setup,
log rotation, task scheduling, exceptional exits and compiled identity
remain separate questions. No normalization or byte credit claimed here.
