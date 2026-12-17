# RE-012 — Where does the periodic state writer obtain its snapshot?

Component `node-runtime`. Linux x86-64 node #115, 105,896,032 bytes,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses are linked hexadecimal VAs. Ends are exclusive.

## Evidence

Change types: non-ui

Proof of change: [read.rs](../../../src/node-runtime/src/stream_msg/visor/read.rs)
implements the slow reader, the compact input adapter and the read counter.
[visor.rs](../../../src/node-runtime/src/stream_msg/visor.rs) connects the
reader to the rolling file and hourly writer. [stream_msg.rs](../../../src/node-runtime/src/stream_msg.rs)
exports the reader and its input. [gossip_config.rs](../../../src/node-runtime/src/gossip_config.rs)
removes a spurious seventh public field. Code constructing the resolved
configuration directly must remove that field. The six wire fields are unchanged.

Test results and runtime logs: [validation.txt](validation.txt) records
the two release builds, output checks, Rust and Python checks, earlier
repository failures and the final pre-manifest status. The [tests](../../../src/node-runtime/tests/visor_read.rs)
cover an intervening write, shared reads across a clock rollback, unwinding,
eight readers, compact corruption and the resolved gossip field list.
Only rebuilt Rust ran, using temporary local files and synthetic data.
The captured node was read as data. No captured program, chain activity,
private input or external networking was used.

## Control flow

The [publisher](../RE-012-node115-visor-state-publication/) enters 5648400
with a 64-byte destination, the runner and the 15-byte get_visor_state name.
The first two pointers of the closure both address the runner. The third
points to the name. Mode 1 selects the [executor adapter](../RE-001-node115-rwlock-executor-suspension/).
With inactive preflight flags 4e47147 places a zero word followed by
the two name words in its frame and passes that key through 4e47188.
The direct path from 4f2540d goes through 4f25462 to 4fc4770. The
second call from the same FDE at 4f25c36 has a separate setup.

The shared lock is at runner +6a8. The uncontended path adds 16 at
4fc4803. The sentinel 1,000,000,000 at +128 from 5649bfa selects the
untimed writer-tracking branch. In both branches the TLS lookup
5a39880 yields a pointer. When its first word is nonzero and that
worker's +110 equals runner +b48, the read runs inline. The null
and different-worker-pool cases call 4f09eb0 and 59e8b20 respectively.
Their scheduling behavior is outside the replay.

The engine begins at +6b0. Its +450 gives the pointer loaded at
runner +b00. The two complete field-copy sequences run at
4fc48aa..4fc4911 and 4fc4a07..4fc4a6e.

| Compact source | Result | JSON name |
| --- | --- | --- |
| +18 | +10 | hardfork_version |
| +10 | +18 | initial_height |
| +28 | +20 | height |
| +10e8 and +10f0 | +0 and +8 | scheduled_freeze_height |
| +60 through +6b | +28 | consensus_time |
| UTC call through 64e0990 | +34 | wall_clock_time |

The PSHUFD immediate 4e swaps the two loaded 64-bit halves. The initial
height is independent of the current height and the replay initializer.
The optional field serializer compares a full word with one at 509b609.
The adapter accepts the materialized 42c8-byte layout described by the
[ABCI restore reader](../../../src/node115-abci/src/state.rs). Its size,
tag and Chrono validation are safety checks for incoming bytes. They do
not occur in the native typed loads. Caller projections can instead
supply the five typed fields from live state.

The UTC sample follows the engine loads and precedes the shared release
at 4fc4960 or 4fc4b89. The inner profile call at 4fc4d26 receives +b20.
The outer minute lock at +b50 is acquired only after this read returns.
The second UTC sample at 564846b drives the UTC millisecond calculation,
clamped to zero. Both DIV widths divide by +b58. A strictly larger
quotient replaces +b60 and resets +b68 before counting the completed
read. Otherwise the old bucket stays in place. INC and CMOVNE saturate
the count at the unsigned maximum. The release precedes the four result
stores at 56488e4..56488f7. The constructor at 5649c75 initializes the
outer mutex, width, bucket and count to 0, 60000, 525600 and 0.

## Gossip field correction

The [original crate notes](../RE-012-node115-node-runtime-crate/) grouped
adjacent strings together. The six calls through r14 in 5656a20 use
explicit lengths. The last name starts at 92a7e2 with length 19, ending
exactly at 92a7f5. This agrees with the [JSON and MessagePack decoders](../RE-012-node115-gossip-config-decoder/)
and the [rebuilt formatter](../RE-005-node115-transport-runtime-logic-byte-matches/).
The following 31 bytes spell slow_abci_engine_read_increment. Six slow
read wrappers supply this label and the 0.01 and 0.05 settings to
the timed reset. [records.json](records.json) contains the six call
chains, constructor, name references, relocations, FDE digests, source
locations and both read paths. The local bucket observer keeps sample
statistics. Global reporting, threshold scaling and callbacks remain open.

## Replay and limits

[runner.py](runner.py) extends the earlier publication interpreter with
the read wrapper, preflight branch, closure, same-pool copy, release,
minute arithmetic and both result copies. Five pinned atomic sites use
sequential uncontended semantics. Stubs supply the inactive TLS outcome,
matching worker, monotonic timestamps, differences and UTC samples.
The interpreter overwrites the input engine on the first UTC call to
catch late loads. It skips inner reporting at 4fc4c65..4fc4d2c and
outer timing aggregation at 56485a2..5648895, after checking the reset.
The earlier publisher's formatting, file and sleep boundaries still apply.

[compare.py](compare.py) checks 192 inputs in both modes against two
builds of [driver.rs](driver.rs), using the real temporary snapshot
and history files. The comparison includes two 64-bit counter words
and two four-byte lengths per pair. [cases.tsv](cases.tsv) preserves
every input, expected counter, 64-byte result and both output records.
Each mode crosses 63 reset boundaries. Two extra saturated cases run
only in the interpreter. The initial preflight selector mutation at
5648443 did not change the output. All 192 idle-thread replays converge
despite the different branch trace. The separate 20 one-byte controls
each cause a difference or a failed invariant.

This proves a bounded read path. It leaves contended lock scheduling,
pool transfer, the complete engine, application wiring, callbacks and
native unwind behavior open. The alternate writer-tracking mode uses
a synthetic time origin without a waiting writer. There is no new
byte window, normalization mask or full identity claim.

From the repository root with Python, Capstone 5 and Rust 1.95.0 run

```sh
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-visor-state-read
for n in 63 64
do
    CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm bash "$p/build.sh" "$d/build$n"
done
python3 -B "$p/verify.py" "$d"/build{63,64}/visor_read
```
