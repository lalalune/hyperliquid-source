# RE-012 · #3927 · Replay response lifetime

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The question is whether the worker still
owns the response vector when it attempts a slow-channel send.

## Observations

[verify.py](verify.py) reads the pinned image as data. [records.json](records.json)
binds each of the four FDEs to its size and unmasked byte digest. The trace uses
the [replay worker interpreter](../RE-012-node115-gossip-replay-worker/replay.py)
and synthetic inputs. It never launches the captured program.

* The writer at `0x4fcb590` moves a 24-byte header from stack offset
  `0xc8` to `0x20`. The three interpreted intervals relative to the writer
  are [0x20a, 0x226), [0x2dd, 0x3da) and [0x5f0, 0x62a).
  With the report cell ready and stable state, the 80-byte result contains
  that header at +0, height at +24, a flag at +32 and a 40-byte record at +40.
  The flag tracks equality with the configured freeze height. The test
  checks the record's fields and verifies its transfer including padding.
* The apply hook supplies those bytes to the worker at `0x5a6e1e0`.
  The archive call at `0x5a6f991` precedes the timing call at `0x5a6f9ab`.
  Cleanup starts with the call to `0x5a50880` at `0x5a6f9b9`.
  For tag 0 the header is in the archive at +96 and the call to
  `0x5b4dae0` comes from `0x5a5091a`. For tags 1 and 2 the same helper
  is called from `0x5a6f9d3` on the worker's local vector.
* Both paths finish before `0x5a6f9f9`, including when the channel is closed.
  Each live 56-byte row has two synthetic nested elements with stride 64.
  The trace observes 96 element drops, 48 inner frees of 192 bytes and 48
  outer frees of 56 times capacity. Reserved empty vectors free storage.
  Zero-capacity vectors skip that free.

[cases.jsonl](cases.jsonl) stores capacity, length, archive tag, height,
channel closed, pause, worker trace and release events. The four shapes
(0,0), (3,0), (1,1) and (3,2) cross full archive mode, heights 10 and 11,
channel state and pause. Tags 0/1/2 mean full/hash/absent (32/16/16 cases).
The trace suffix records archive R, timing T, archive cleanup D, completed
response cleanup at the channel decision F, optional slow send S, cache
update K and optional wait W.

## Reconstruction and limits

In `src/node-runtime/src/peer_sync/replay.rs` the archive borrows the
responses. Explicitly dropping the owned value immediately after timing
reproduces the observed lifetime. The driver in `tests/gossip_replay.rs`
and its inbox fixture under `src/node-runtime` use a weak reference to
detect both early release and retention through the send.

The owner and field names are interpretations. The writer slices skip lock,
receipt and profiling work. The wrapper at `0x4f122c0`, attachment finalizer,
nested outcome destructor, allocator and external I/O remain hooks. There
is no claim about contention, unwinding, real wait duration, native allocator
behavior, complete wrapper execution or binary identity. No gate changes.

## Evidence

Change types: non-ui

Test results: Four Python tests and 29 focused Rust tests passed. Six
single-byte controls change the vector source, freeze comparison, timing
pointer, both outer size multipliers and nested stride. Each is rejected.

Proof of change: The regression observed one live reference during slow send
before the fix. It now observes one during timing and zero at send entry.
The independent image trace checks both release sites across all 64 cases.

Runtime logs: [offline.log](offline.log) includes the target digest,
tool versions, commands, negative result and passing reruns. Run from the
repository root with the pinned artifacts and vendored Rust dependencies.

```sh
p=research/work-items/RE-012-i3927-replay-response-lifetime
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_replay_response_lifetime_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --lib --test gossip_replay --test gossip_relay --test replay_worker_timestamp_atomicity
```
