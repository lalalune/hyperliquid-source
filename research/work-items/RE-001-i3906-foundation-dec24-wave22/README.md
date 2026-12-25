# RE-001 / #3906: foundation, wave 22: watcher of a worker's scheduling delay

Two functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Each rebuilt
function has the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x15ed290`, async block at `base/src/lu.rs:310:62` | 1,732 | 1,486 | first party |
| `0x14e5330`, `Iterator::next` of the task intervals | 1,528 | 1,520 | tokio-metrics (vendored crate) |

## What they do

`0x15ed290` runs beside a named worker. For each interval of the worker's tokio-metrics monitor it takes the mean scheduled
duration (total duration divided by count, whole nanoseconds) in seconds and records it, with the count:

- in an observer of its own, if the worker's name starts with `tokio_scheduled_observer`. The observers are in a locked
  map at `0x64f03f8`; a new one gets mode 1, primary threshold 0.1 and secondary threshold 1.0;
- always in one shared observer behind a lock at `0x64f0428`.

Then it sleeps for 60 seconds. `0x14e5330` returns the difference between the current totals and those of the previous
call, and the maximum idle time since then, which it resets to zero.

The sample is 0xe0 bytes: ten counters, then nine durations. That is the order rustc gives the public fields of
`tokio_metrics::TaskMetrics`, and it puts the count at +0x20, the duration at +0x80 and the `Option` niche at +0xd8, as in the
node.

## What the source form decides

| Change from the harness | Bytes of `0x15ed290` | Observation |
| --- | ---: | --- |
| none | 1,732 | equal |
| new observer changed in the closure, not through a function that takes a closure (`tap`) | 1,653 | one 608-byte copy is missing |
| `match` on the map entry, with a builder method | 1,734 | not equal |
| seconds computed in place, not in a small function | 1,664 (without `tap`) | a 128-bit multiplication is not narrowed |
| iterator type without a type parameter | 1,733 | `next` is called through the GOT |

For `0x14e5330` the order in which the fields of the difference are computed matters: declaration order gives 1,546 bytes.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Panic locations are compared by file, line and column (310:62, 328:38 and 336:34 of `base/src/lu.rs`).
- Nine operands are not proven, because the harness has other bodies for the callees: the observer's record `0x1547530` (twice, a
  65-byte stand-in; it has its own exact match), the parking_lot slow lock (twice, 1,709 bytes here, 1,693 in the node), the
  tokio timer drop `0x15f5af0` (twice), two `Arc::drop_slow` bodies of tokio (`0x5ce8da0`, `0x5ce86d0`, same size), and the sampler
  `0x5cfebc0` (`RawMetrics::metrics`, a placeholder here).

Build devices, not claims about the node: the blank lines and indentation that put the calls on the node's lines, the type
parameter of `Intervals` (any generic iterator would do), and the other users in `lu.rs` and `root.rs`. The observer constructor is the
source of RE-006-i3911-transport-dec24-observer-constructor. Names of functions, statics and thresholds are inferred. No
component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
