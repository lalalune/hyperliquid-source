# RE-012 · Which deadline ends an NV stream read?

Component `node-runtime`, Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are hexadecimal ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [NvSender::forward_timed](../../../src/node-runtime/src/peer_sync/channel.rs)
owns the stream and the channel sender for the reader task. The
[typed decoder](../../../src/node-runtime/src/peer_sync/session.rs)
is [exposed](../../../src/node-runtime/src/peer_sync.rs) so the caller
can pass the reconstructed asynchronous transport directly. A frame
error, an outer timeout and a closed receiver have distinct exits.

Test results: [The Rust comparison](../../../src/node-runtime/tests/nv_reader.rs)
agreed with [501 schedules](decisions.tsv) on the reader outcome,
poll and cancellation order, socket release and the payloads drained
after closure. The static runs produced 2,454 deadlines, 5,220 read
polls, 2,925 deadline polls, 2,766 suspensions, 2,136 decodes and 1,953
publications. Each of timeout, frame error and decode error occurred
159 times. The remaining 24 runs reached publication after closure.
A separate test cancels the entire task while a read is suspended.
[Two fresh release builds](build.sh) produced identical executables.
Each passed the schedules, 30 paused-clock framed reads and three
immediate errors. Ten mutation controls changed their observations.

Runtime logs: [Offline checks and the initial failed assertion](validation.txt),
[static instructions, FDEs, exact-read cases and mutation outcomes](records.json).
The earlier repository-wide test run had failures. All I/O in the
[release comparison](driver.rs) used in-memory duplex streams. No
captured process, public network, private key or chain operation was used.

## Observations

* 5a808e6..5a80931 sets up `nv_stream_msg`, `gossip stream msg`,
  10,000,000 and two zero flags. 5a8095e loads binary64 20.0 at
  459b70. The duration computed at 5a80a26 is added to the clock.
  5a80cb9 calls 5ab4390 before 5a80cf5 polls the deadline via
  64e1358. A completed read bypasses that poll, including on error.
  When both return pending the selectors at offsets 918, 910, 908,
  902 and 8d9 hold 3. Resumption reuses the same deadline.
* 5ab43f1 bypasses separate header timing for this call. 5ab4746
  polls a five-byte exact read. A ready header can reach a second
  timer with label `tcp_read_exact` and the same constant at 459b70.
  5ab53f8 polls the body before 5ab5421 polls this inner timer.
  A ready body error or the timeout built at 5ab54c7 therefore
  reaches the outer caller as a completed frame result.
* An initial test expected only the outer timer. It failed with
  `lu::timeout tcp_read_exact: deadline has elapsed`. The
  [nested trace](nested.py) resolves this case. With both timers ready,
  `ht` ends at the inner timer without polling the outer timer.
  With just the outer timer ready, `ho` cancels the pending body.
  With an incomplete header, `t` reaches only the outer timer.
  Repeating after a suspension or after a successful publication
  preserves that order. At the Rust transport boundary, prefixes of
  0, 1 and 4 bytes hit the outer timeout. Prefixes of 5, 6 and 10
  supplied immediately hit the body timeout. Delaying the latter
  prefixes by one second restores the outer timeout. Raw and LZ4
  cases agree. A complete message delivered at second 19 moves
  the next expiry to second 39.
* 5a80de7 calls 5860bb0 with the same decode limit. 5a80e31 calls
  5a45860. The pending body case selects 5a462f0 at 5a458ae,
  whereas the plain pending header has no inner timer. 5a458fb
  reaches the timer destructor. 5a80ede calls the
  [broadcast sender](../RE-012-node115-gossip-nv-channel/).
  Success returns to 5a808d8 for a new deadline. The error path
  references the reader warning at 434e56 and peer address before
  error release, socket destruction at 5a81234 and sender teardown.
  64e0178 resolves to 5ce9840, which references the 20-byte elapsed
  message at 94d332. 5a80fc2 uses the outer label and format at 4326d0.

## Bounds

[The interpreter](reader.py) reuses the channel and session fixtures.
It supplies completed frame bytes or pending phases 4 and 5, a clock,
an ordinary task-budget path, runtime handles, timer readiness, peer
address, formatting, and selected drops. The second interpreter
retains 5ab4390 down to the exact-read polls for twelve cases. Its
synthetic timer inputs isolate poll priority independently of whether
a given ordering can arise on a physical clock. The schedules use
`p` for pending, `t` for expiry, `e` for error, `x` for invalid
tag, `a` and `v` for transactions including a trailing-byte case,
and `b` for the [worker block](../RE-012-node115-gossip-nv-worker/frames.tsv).
Nested cases add `h` for header, `i` and `o` for single-timer
expiry and use `t` for simultaneous readiness when inside a body.
The Rust comparison excludes internal finish and error-owner events.
The caller selects task spawning, logging and the timer implementation.
The synchronous convenience reader still requires external deadlines.
These checks do not establish scheduler, allocator or code identity.

## Reproduce

```sh
p=research/work-items/RE-012-node115-gossip-nv-reader
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
for n in 98 99; do
    CARGO_BUILD_JOBS=3 TMPDIR=/dev/shm bash "$p/build.sh" build$n
    "$d/build$n/target/release/verify-peer"
done
cmp "$d"/build{98,99}/target/release/verify-peer
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime \
    --test gossip_checkpoint --test gossip_batch
make reproduce
make verify catalogue-check
```
