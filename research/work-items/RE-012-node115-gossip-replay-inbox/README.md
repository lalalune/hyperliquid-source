# RE-012 / RE-017 · Which publications reach the synchronous replay worker?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All PCs and offsets below are hexadecimal unless otherwise indicated.

## Evidence

Change types: non-ui

Proof of change: [ReplayInbox, ReplaySender and ReplayWorker::run](../../../src/node-runtime/src/peer_sync/inbox.rs)
implement one blocking receiver with a shared unbounded FIFO, pending
count, close indication and terminal cleanup. The [forwarding contract](../../../src/node-runtime/src/peer_sync/reconnect.rs)
now identifies the common queue. Both methods consume their input even
on rejection. The [NV reconnect integration](../../../src/node-runtime/tests/nv_bootstrap/reconnect.rs)
checks the actual verified block deliveries using the [test sink](../../../src/node-runtime/tests/nv_bootstrap.rs).
[Mixed queue and worker tests](../../../src/node-runtime/tests/gossip_replay/inbox.rs)
also cross the transaction cache, replay relays, early parent failure,
unread owner destruction and ordinary drain.

Test results: [108 schedules](inbox.jsonl), 12,329 send attempts, 10,507
received items, 1,776 unread pairs disposed, 46 rejected attempts and 85
terminal reads. Both optimized links passed 12 tests including the 611
NV reconnect scenarios. [Runtime and application logs](validation.txt)
retain the initial missing direct dependency in the standalone test
link and the separate repository failures. Both codegen objects agree
and both pairs of test executables compare equal. This concerns local
reproducibility only.

Runtime logs: [FDEs, PCs, bytes, slots, seven receive retry or close
cases and six instruction mutations](records.json). The captured binary
was read as data. The tests use synthetic owners, offline application
fixtures and local loopback, with no signing, chain or public network.

## Joined observations

1. The [producer capture](../RE-017-node115-replay-queue-producer-capture/README.md)
   and [consumer descriptor](../RE-012-snapshot-replay-receive-descriptor-origin-115/README.md)
   identify the selected common object. This check starts with Q shared
   by the NV state at +c8 and receiver descriptor at +0. It supplies
   a common metering owner at +d0 and +8 respectively. Initial segment
   and queue coordinates follow the [constructor](../RE-017-node115-replay-queue-constructor/README.md).
2. The two interpreted sender paths start at 0x5a81945 and 0x5a8897c.
   Each increments the auxiliary owner at +10 and checks Q+1c0. An
   open channel reserves two units, then calls 0x581b0c0 with Q+80.
   Each 16-byte pair has a shared second owner. Blocks have a first
   owner and transactions put zero first. Closure releases the payload
   before reversing the count. A successful block advances the NV
   round, consistent with the [delivery observations](../RE-012-node115-gossip-nv-delivery/README.md).
3. The producer advances its index at 0x581b0d1. Segment changes include
   allocation, publication and reuse. The store at 0x581b252 precedes
   the readiness bit. 0x5ab6df0 probes 0x581a100 with Q+1a0 and Q+80.
   It checks the reader index and segment, moves a ready pair and
   advances the reader. A successful read subtracts two at 0x5ab7030
   or 0x5ab705b. Only a returned item decrements the external count at
   0x5ab71ad. Sequence lengths include 31, 32, 33 and 1,025 items.
4. The [interpreter](queue115.py) uses the initialized, outside-runtime
   TLS arm. When the first probe is empty it enters the registration
   boundary through 0x64e0518 and checks again. On a second miss with
   an open receiver it parks at 0x5ab7137 and then retries. A second
   interpreter shares the heap with an independent stack. It publishes
   a block, a transaction or the last-sender marker at registration or
   at park. Each arrives at the next probe. A further case supplies
   receiver closure with an empty permit count and requires no park.
5. 0x5a3a1e0 calls 0x581c6c0 only on the last sender. Its bit 33
   follows retained slots. The ready-bit test at 0x581a276 has
   priority. 0x5a6e335 takes tag 1 into the [existing worker](../RE-012-node115-gossip-replay-worker/README.md).
   On closure it branches to 0x5a70087, which calls 0x5a3a150 at
   0x5a700a4. Separately, the receiver-drop tests follow that destructor
   through 0x5aab4c0. It sets the closed bit and drains unread owners
   without subtracting the normal receive metric. Rust exposes pending
   only on the live receiver.
6. The [checker](verify.py) compares Capstone and interpreter lengths,
   checks the worker edges, and records changes under altered counter
   offsets, slot mask, permit subtraction and receiver close bit.
   `inbox.jsonl` stores the plan, observed live count after each step
   and traversal. Lowercase b and t publish, r reads, s drops the
   sender, n observes the terminal result and c drops the receiver.
   Uppercase B and T mark entry to the publisher and R marks each probe.

## Limits and reproduction

This is a sequential replay with deliberate publication interleavings.
TLS setup, waker registration, actual blocking, allocator, lock release
and final weak-owner destruction are boundaries. The check uses spare
owner references to observe decrements. It does not establish arbitrary
thread interleavings or track private state. The runtime uses the Rust
standard library unbounded channel. The available net-utils Tokio
channel is behind a non-default registry-dependent feature. The default
node build retains its existing offline inputs. Production task startup,
fully connected application and execution services, Tokio implementation
identity and linked binary equivalence remain open. No milestone or byte
denominator changes.

```bash
p=research/work-items/RE-012-node115-gossip-replay-inbox
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
for n in 124 125; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
