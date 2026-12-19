# RE-012 #3911: replay the #115 queued outbound worker 0x5a7f6f0 against `Outbound::send_at`

- Component ID: `transport` (issue #3911: the queued sender's client use: connect and write deadlines,
  retry cooldown, reconnect cutoff, drop count). The worker's source coordinate is
  `node/src/consensus/network.rs`; the Rust side is `Outbound` in `src/net-utils/src/tcp/client.rs`, driven by
  `src/net-utils/src/tcp/outbound.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: this lane's branch on origin/main `49fa6600b0`. This packet imports the
  [client-write replay](../RE-012-i3911-client-write-replay/README.md) verify.py, and through it the writer and
  reader replays.
- Claim status: observation for the interpreted #115 paths and the recorded boundary inputs; inferences listed below
- Scope included: the worker poll `0x5a7f6f0..0x5a8024b` (2,907 B, exact FDE), run as #115 code from its
  initial state through dequeue, both age gates, the retry cooldown, connect, the reconnect cutoff, the write
  and the receiver-closed exit, together with the `Client::write` poll `0x5ab2e60` and the frame writer it
  awaits, also run as #115 code.
- Scope excluded: byte identity (no registry window or extent status changes); the queue read `0x58193b0`,
  the permit release `0x5ce5310` and the connect poll `0x5ab2680` (scripted); the coop-budget exhaustion path
  `0x5a7fef4`; unwind paths; real Tokio timers and sockets.

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-outbound-worker-replay/verify.py              # replay, compare with vectors.tsv/records.json
python3 research/work-items/RE-012-i3911-outbound-worker-replay/verify.py --self-test  # plus the 8 byte-patch controls
CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib outbound_send_matches_the_115_worker_replay
bash research/work-items/RE-012-i3911-outbound-worker-replay/mutations.sh                # 9 client.rs and 2 vector mutations
```

The run is static and offline; the binary is never executed. `offline.log` holds the replay, the controls,
the crate tests under three feature sets with the origin/main baseline, the release build and the mutations.

## Evidence

### Harness

The worker is polled as `0x5a7f6f0(rdi = future, rsi = cx)`, state byte `+0x1e9` (table `0x939a0c`). The initial
state holds the description `String` at `+0x00`, the `SocketAddr` at `+0x18` and the receiver at `+0x38`. State 0
moves them into the `Outbound` at `+0x68`: client `+0x68` (stream tag 2 = None, description `+0x100`, address
`+0x118`), `failed_at` `+0x138` (nanos `+0x140`), `reject_before` `+0x148` (nanos `+0x150`), `connected_before`
`+0x158`, dropped `+0x160`. These are the `Outbound` offsets that `client.rs` already asserts (`+0xd0..+0xf8` from
`+0x68`).

Run as #115 code: `0x5a7f6f0`, the `Client::write` set of the client-write packet, and `0x5c84210`
(Instant subtraction). Scripted, with inputs checked or recorded:
- the queue read `0x58193b0(out, chan+0x1a0, chan+0x80)`: a 24-byte item `(Arc<Vec<u8>>, Instant)`, or the
  nanos niche 1,000,000,001 (empty) or 1,000,000,000 (closed);
- the permit release `0x5ce5310(chan+0x1c0, 1)`, which must find the byte lock held;
- the connect poll `0x5ab2680`. The harness checks that its future is at `+0x200` and points at the client
  `+0x68`, and records the seconds at future `+8`. Success installs the stream as in the RPC exchange packet;
- the clock `0x5c842e0`. Reads from the worker return the item's scripted time; a connect result may move it.
  Reads from inside `Client::write` return the same time;
- the call-site cache: its state `0x64f01d8` is held incomplete, so every check reaches `Once::call`
  (`0x64df9f0` → `0x5c87d50`) and is counted;
- the waker registration (`0x5ce91b0`), the payload and channel releases (`0x5a8e7c0`, `0x5a8bd00`), the drain
  `0x5aab270`, the stream drops `0x5b26b00`/`0x5a50650`, the connect-future drop `0x5a5b2e0`, and the anyhow drop
  reached through the error's vtable;
- the socket `poll_write` and the timer entry poll, as in the client-write packet.

`lock cmpxchg byte` at `0x5a7f98b` and `0x5a7f9d5` (`f0 41 0f b0`) is outside the interpreter's decoder. This
packet decodes it, packet-locally, as the `0f b1` form at width 1. `tools/x86_115.py` is unchanged.

### Observations (19 cases, 34 items)

Per item: payload, queued and clock times, connect attempts (seconds and result), write seconds, bytes accepted
by the socket, worker clock reads, call-site checks, drop count, `failed_at`, `reject_before`,
`connected_before`, stream present, written. Per poll: the state the worker waits in (3 queue, 4 connect,
5 write, 1 closed).

- **Order and inputs.** The first clock read gives the age. Stale if `age > 5.0` (`ucomisd 0x4593d0`, `jbe` at
  `0x5a7fae4`); exactly 5.0 passes. A failure timestamp leads to a second read. The worker cools down while
  `age < 2.0` (`0x458eb0`, `setb` at `0x5a7fbb7`); exactly 2.0 admits. A connect attempt reads the clock (`started`),
  builds the future with 2.0 (`0x5a7fbf3`) and polls `0x5ab2680`. Then a third read re-checks the age, the stream
  and the cutoff. The write future is built with 20.0 (`0x5a7fdf3`).
- **Counts.** `failed_at` is set from a new clock read on every connect or write failure. The call site is checked
  only when `failed_at` was None, and on every successful connect. A successful connect clears `failed_at`, resets
  the drop count to 0 (`0x5a7fcc0`) and sets `connected_before`. It sets `reject_before = started` only after a
  failure or an earlier connection (`0x5a7fc80..0x5a7fca9`). Stale items, cooldown or cutoff rejections and
  failed writes each add 1 (saturating). A completed write adds nothing.
- **Cutoff.** An item is rejected when it was queued strictly before `reject_before`. The seconds compare signed,
  the nanoseconds unsigned, and equality is accepted (`0x5a7fdaf..0x5a7fdd2`).
- **Clock reads.** 1 for a stale item and 2 otherwise, plus 1 for the cooldown read while a failure is recorded,
  1 for a connect attempt and 1 for each failure.
- **Resources.** Each dequeued item releases one permit under the byte lock and its payload `Arc` exactly once.
  A pending connect suspends in state 4 and a pending write in state 5; the next poll resumes them. An empty queue
  registers the waker between two reads and suspends in state 3. A closed queue drops the installed stream
  (`0x5a50650`), frees the description, drains the receiver and returns Ready in state 1.
- **Timers.** With every timer fired during a pending write, the chunk deadline (also 20.0 s) is polled first and
  its error `lu::timeout tcp_chunk: deadline has elapsed` is the write error. The outer 20.0 s deadline is not
  separately reachable from this caller.
- Coverage: `0x5a7f6f0` 425/596 instructions (capstone listing), `0x5ab2e60` 317/588.

Byte-patch controls (`verify.py --self-test`), each changing at least one case:

| Control | Site | Cases changed |
| --- | --- | ---: |
| stale gate `jbe` → `jb` (5.0 is stale) | `0x5a7fae4` | 1 |
| cooldown `setb` → `setbe` (2.0 still cools) | `0x5a7fbb7` | 3 |
| connect seconds 2.0 → 3.0 | `0x5a7fbf3` | 18 |
| write seconds 20.0 → 21.0 | `0x5a7fdf3` | 16 |
| first connect also sets the cutoff | `0x5a7fc93` | 15 |
| drop count reset to 5 instead of 0 | `0x5a7fcc0` | 17 |
| cutoff rejects equal times (`setb` → `setbe`) | `0x5a7fdb5` | 4 |
| write error handled as success (`je` → `jmp`) | `0x5a7fe66` | 4 |

### Rust comparison (`src/net-utils/src/tcp/client/outbound_replay_115.rs`)

`Outbound::send_at` now takes the call-site check as a parameter (`send` passes `cached_arguments`). In test builds
`Outbound` takes its client as a type parameter bounded by a private `Link` trait (`is_connected`, `connect`,
`write`). `Client` implements it by forwarding to its inherent methods. Other builds keep the concrete `Client`
and the same method bodies, which are expanded once through the `link_impl!` macro. The test's `Link` scripts the
connect result, as the native side does. Its write is the real `Client::write` over a scripted socket. The worker's
clock and call-site closures count their calls. A `T` poll advances the paused runtime 61 s.

All 34 items in 19 cases match every compared field, and every poll status matches. The test also requires that
the Rust worker consume each poll's script in the native order.

### Controls (`offline.log`)

- Reconstruction mutations of `client.rs`, each failing the test (file restored):
  - connect seconds 3.0;
  - write seconds 21.0;
  - stale gate `>= 5.0`;
  - cooldown `<= 2.0`;
  - cutoff `queued <= start`;
  - no drop reset on connect;
  - a cutoff on the first connect;
  - a call-site check on every failure;
  - a failed write not counted.
- Vector mutations (drop count, write seconds), each failing the test.

## Inferences and unknowns

- The roles of `0x58193b0` (bounded block read), `0x5ce5310` (permit release) and the scripted releases follow
  [RE-012-node115-channels](../RE-012-node115-channels/README.md) and the call sites, not their bodies.
- The queue item layout `(Arc<Vec<u8>>, Instant)` is the one `outbound.rs` asserts; the payload is read at
  `Arc+0x18` (pointer, length) by the worker.
- The coop budget is held at 128 and never exhausted; `0x5a7fef4` (wake and yield) is not executed.
- The receive loop itself (`outbound::run`) is not compared: Rust uses Tokio's `Receiver::recv`, and the native
  read is scripted.

## Results and limitations

- 19 cases (34 items) replayed on #115; all 34 items and every poll status match `Outbound::send_at`.
  All 8 byte-patch controls change the observations, and all 11 mutations fail the Rust test.
- Behavior evidence only. No byte window, extent status or progress gate changes.
