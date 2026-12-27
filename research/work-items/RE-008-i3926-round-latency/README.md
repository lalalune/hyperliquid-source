# RE-008 #3926 · From expired rounds to latency rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8b7fc45d0f`. Addresses are ELF virtual addresses. The
[retain probe](../RE-011-i3917-round-latency-retain/README.md) identified the
rules at two predicates. Its tests used expectations from disassembly.
This packet follows both paths from the owning clock read through the
update, then queries the same records through the projection reader.

## Result

The [base crate implementation](../../../src/node115-base/src/latency_rounds.rs)
feeds [TimedEma](../../../src/node115-base/src/guards/ema.rs) and exposes the
actual accumulator pair as a [projection record](../../../src/node115-latency-ema-projection/lib.rs).
The caller supplies the current timestamp and the log callback. Keys are
synthetic 20-byte values. Names and the public Rust interface are inferred.

At the 200 ms deadline the round leaves the map. A vote at that exact delay
updates the latest round and contributes a line, but misses the strict
timely-vote condition. With an eligible start and a member still missing,
the sample is 400 ms. A vote one nanosecond earlier is timely. Negative
delays contribute zero. An earlier round can change the average without
replacing the latest latency.

The [model transcript](model.log) covers 14 scenarios. Each runs eight ways
with the rounds, individual votes and statistics independently stored in a
ring or a tree. Small vote and statistics rings wrap. The three-round case
removes numbers 7 and 8 while retaining 9. Starting with 33 rounds also
exercises internal separators and three leaf nodes. Removing one leaves a
32-row tree, removing two returns a 31-row ring. The model checks retained
rows in order, the original member set, and allocation and release sizes.

## Evidence path

| Function | Observation |
| --- | --- |
| `0x5a722f0` | One supplied time sample. The context uses rounds at +264, stats at +328, logs at +360 and start at +392. |
| `0x4de2150` | Dispatches to ring retention or tree extraction and checks the remaining length against 32. |
| `0x57d4af0`, `0x514ef40` | Compare the deadline, copy the member set, walk votes, update known rows and account for missing members. |
| `0x5a72580` | Four sites feed the tracker at value +16. A call can still be rejected by its own clock gates. |
| `0x5a327a0` | Reads the same map through the query environment and projects each of the four fixture keys plus a miss. |

[model.py](model.py) uses the repository's static instruction interpreter.
It follows the duration conversion, Chrono helpers, map and set operations,
occupied log lookup, EMA arithmetic and projection. The common interpreter
stops at the signed 32-bit form of CVTSI2SD. The local extension handles
only the three observed sites. Twenty-one checks exercise both signed
limits, negative fractions, zero, positive fractions and preservation of
the upper vector lane.

Hooks supply the clock, memory comparisons and moves, allocator shim,
allocation and release, exponential, fused multiply-add and log sink.
Fused arithmetic uses exact rational intermediate values on these finite
inputs. The log sink checks the two timestamps and records key, number and
latency. Log entry creation, file output, allocator internals, independent
libm rounding, timer scheduling and network replay remain open. The model
does not run the captured executable.

## Checks

[cases.tsv](cases.tsv) stores one row per scenario after the eight model
paths agree. The first seven columns are name, now, start, prior round,
round count, votes and members. Times are offsets in nanoseconds from the
first round or, for votes, its own round. Outputs are retained numbers,
log arguments and rows. Each row holds key number, latest round, latest
latency, last timely vote, numerator, denominator and projection. Floats
are compared as binary64 bits. A dash denotes an absent field or empty
list. The [Rust test](../../../src/node115-base/tests/latency_rounds.rs)
reconstructs all eight layouts for every row and compares all 112 outcomes.

Six in-memory comparison changes each alter only the intended predicate.
A seventh changes the 32-row boundary. Four separate Rust edits also fail
the differential. [rust.log](rust.log) contains the relevant test-runner
lines. In isolated source copies the changes were `> now` to `>= now`,
`latency < LIMIT` to `latency <= LIMIT`, `number > stats.round` to
`number >= stats.round` and `tree.len() <` to `tree.len() <=`.

The older machine-code probe still differs at both predicates. No code
window, instruction identity, complete ownership or gate change is claimed.

## Offline reproduction

From the repository root on Linux x86-64 with Python 3.12 and Rust 1.95.0,
the pinned capture and vendored dependencies, run

```sh
set -eu
p=research/work-items/RE-008-i3926-round-latency
export CARGO_NET_OFFLINE=true
sha256sum -c "$p/MANIFEST.sha256"
python3 -B tests/test_round_latency_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

The Python suite replays the model, verifies the recorded outcomes and
executes the named Rust integration test in an isolated target directory.
