# RE-012 — How do the fast and slow ABCI drivers configure block timing?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input is `artifacts/node/115/hl-node`, 105,896,032 bytes. Working
tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Addresses
and byte offsets are hexadecimal with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [observers.rs](../../../src/node-runtime/src/stream_msg/observers.rs)
joins [the sampler](../RE-012-node115-abci-latency-windows/) to the existing
[aggregates](../RE-001-node115-foundation-observer/) and daily output.
[stream_msg.rs](../../../src/node-runtime/src/stream_msg.rs) exports the
driver, log and observation types. [DailyLiner](../../../src/node115-base/src/daily_liner.rs)
now also exposes the independent flush of its active RecordWriter.
The ABCI finish path requests that flush on every successful handoff.
It does not toggle the process-wide preference.

Test results and runtime logs: [validation.txt](validation.txt) records
offline builds, comparisons, test runs and concurrent repository failures.
[Tests](../../../src/node-runtime/tests/abci_observers.rs) cover duplicate
registration and release, missing starts, exact clock consumption, the
30-second reporting boundary and forward and backward rotations. Files
are checked before writer drop. All fixtures are synthetic. No captured
code execution, keys, chain actions or external connections.

## Constructor and driver observations

Two RIP-relative calls via 64ebbc8 resolve to 51c9cb0..51c9fc5.

| Driver | Call | Prefix | Output on stack | Secondary seconds |
| --- | --- | --- | --- | --- |
| Fast | 5a6e22a | node_fast | rsp+578 | 0.35 |
| Slow | 5a3468a | node_slow | rsp+2b8 | 0.5 |

The constructor formats the prefix with four suffixes. The first three
call 1548bb0. The fourth calls 1546700. Each temporary string is released
in reverse order. The start date word at +7d0 is initially zero.

| Offset | Suffix | Mode at +25d | Primary input | Secondary |
| --- | --- | --- | --- | --- |
| 0 | _block_duration | 0 | 1.0 | absent |
| 260 | _backlog_from_node | 1 | 1.0 | absent |
| 4c0 | _begin_block_to_commit | 0 | 0.06 | driver setting |
| 720 | _block_times | | | daily stream |

These observations extend the [observer census](../RE-008-abci-step-observer-catalogue-115/).
At 1548bd7 the first clock sets the elapsed-time origins. The second
at 1548c53 supplies the date for resetting totals. 15474d0 uses
configuration byte +48 to select one of 79 factors at 4671d0. Two
descriptor arrays agree with all 79 Rust AwsName spellings. For these
inputs the product stored at +218 is positive and finite. The caller
installs the independent unscaled secondary value at +0/+8 after
construction. This agrees with the [factor selector](../RE-015-scheduled-observer-115/).

All three objects have +25c clear. This is the scaling flag checked
at 15475b1, separate from the mode stored at 1548ddb. Calls contribute
one sample each, including backlog. The last published window's
count pair is loaded from +78/+80 and cached at +10/+18/+20.
The per-observer optional output streams start absent. The purpose of
the mode byte outside the measured path remains unknown. No alert
decision is inferred from the two settings.

## Comparison and limits

[construct.py](construct.py) uses the existing scalar interpreter on both
call-site slices, the sampler and nested observer constructors and the
ready branch of the selector. It substitutes a synthetic configuration
cell, six distinct clock readings, zero-offset time conversion, allocation,
memcpy, the observed single-string formatting form and the daily opener.
It checks ownership, actual field placement, stream handoff and initial
state. The slow interval at 5a34d1c..5a34dcc uses the same signed dword
conversion as the [fast interval](../RE-012-node115-abci-latency-windows/).
The shared evaluator otherwise uses a qword, so this replay checks and
binds the four-byte instruction at 5a34d69 locally.

[verify.py](verify.py) compares the two interval paths and common finish
across 1,243 timing cases. For every driver and configuration combination
it compares both independently built clients with the constructor fields
and timing events, including the exact bits in day totals, and checks
the daily file, ordered record fields and duration. Each client also
checks the complete line against its own Rust serializer. [cases.tsv](cases.tsv)
contains both inputs and observed output. [records.json](records.json)
retains both call sequences, raw constructor, selector and interval bytes,
FDE hashes, configuration names and 20 distinguishing corruptions.

```sh
for n in 53 54
do
    CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm bash research/work-items/RE-012-node115-abci-latency-observers/build.sh work/runtime-gossip-115/build$n
done
python3 -B research/work-items/RE-012-node115-abci-latency-observers/verify.py work/runtime-gossip-115/build{53,54}/abci_observers
```

The API takes a resolved home, configuration, UTC clock and a random word
supplier for registration collisions. Native lazy initialization, allocator
failure, unwind, observer report serialization, asynchronous driver ownership
and exact compiled identity remain open. The current evidence is behavioral.
There are no masked bytes or new registered byte windows in this packet.
