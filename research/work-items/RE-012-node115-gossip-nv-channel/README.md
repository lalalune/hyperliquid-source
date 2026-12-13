# RE-012 · What happens when an NV reader gets ahead of execution?

Component `node-runtime`, Linux x86-64 node #115. Addresses are linked
ELF VAs in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Validation](validation.txt) identifies the checkout, sources and tools.

## Evidence

Change types: non-ui

Proof of change: [The NV channel](../../../src/node-runtime/src/peer_sync/channel.rs)
connects the [live frame reader and session](../RE-012-node115-gossip-nv-session/).
The producer can keep reading during bootstrap. The receiver reports
the number of overwritten messages, resumes at the oldest retained one
and drains pending messages when the producer exits. A closed receiver
rejects future sends. The [comparison](../../../src/node-runtime/tests/nv_session/channel.rs)
also uses a live greeting over loopback, then two transactions, a Block
and an invalid frame. The waiting receiver wakes once. The block can
use both cached transactions despite the failed final read. A subsequent
session has neither the old pending block nor its transaction cache.

Test results: 179 schedules passed, including 173,532 successful sends,
120,825 deliveries, 89 lag notices reporting 31,197 overwritten messages,
260 pending polls, 110 wakes, 152 drained closures and 27 rejected sends.
Twelve branch inversions and a delay constant mutation all changed the
observations. The two fresh release builds had different metadata and
archive bytes. Code objects and six test executables compared equal.
122 runtime tests, 28 selected application tests and 105 selected Python
tests passed. The earlier repository-wide test run had unrelated failures.

Runtime logs: [Offline output](validation.txt), [input and event rows](decisions.tsv),
[instruction and FDE hashes, operands, dispatch tables, interleavings and
controls](records.json). No captured process, public networking, private
key or chain operation was used.

## Selected paths

* The earlier [constructor analysis](../RE-001-node115-nv-broadcast-channel-capacity/)
  identifies the power-of-two rounding. The caller at 5a861b3 supplies
  1,000. The constructor at 5964590 requests 1,024 slots of 48 bytes
  and produces a sender and a receiver sharing the same allocation.
  The receiver starts at sequence zero. The fixture verifies all initial
  positions as index minus 1,024 modulo 2^64.
* 5a80ede enters 5963aa0. A zero receiver count at offset 38 returns
  the rejected pair to 5a80fe1. The error constructor at 5a81590 takes
  the 28-byte message at 93b8fe and releases the owners. Otherwise the
  producer indexes by the old tail AND mask, increments the tail, stores
  the old sequence and receiver count at slot offsets 28 and 20, and
  releases any previous pair via 5956b80. It stores the new pair and
  wakes waiters through 5963c70 after releasing the slot. The observed
  wake call at 5963ec5 also runs outside the tail lock.
* At 5a86f90 the receiver calls 59d6520. Inside 59640e0 an exact
  position match increments the next sequence. A mismatch releases
  the slot before taking the shared lock, then rechecks the position.
  A slot exactly one capacity behind is empty. The closed bit at 50
  selects termination, otherwise the waker pair is compared and a
  single waiter is linked. A different position selects tail minus
  capacity as the new cursor. The difference from the former cursor
  is the skipped count. 59d6549 dispatches via signed offsets at 937a10.
* The ready path acquires the live owners, decrements the slot's
  remaining count, and releases the slot's pair when the count reaches
  zero. Both Block forms and the null-first-word Tx arm are exercised.
  5a8724f receives the selected pair. A pending poll stores states
  4, 3 and 3 at offsets 1a5, 208 and 1f8. Resume follows all three
  dispatches back to 5a86efb. Re-poll with the same waker needs no new
  clone. A different one replaces and drops the former waker.
* Lag enters 5a87090. The warning uses the count and peer, then
  5a8724a jumps back to 5a86dff within the same poll. With 1,025
  sends the unmodified code reports one loss and delivers row one.
  Inverting 596420b instead delivered row 1,024 with no warning.
  [The interpreter](bus.py) also inserts a complete 5963aa0 send
  between the two empty checks and observes immediate delivery.
  Injecting one send after a four-message lag warning produces another
  warning for one and then row five. The Rust callback test repeats
  the latter interleaving without holding the queue mutex.
* On last-sender release 5a81262 sets the closed bit, then 5a8126e
  wakes waiters. Buffered messages remain available. Once empty,
  5a872ea selects the reconnect warning at 93b9d4. 5a87a20 stores
  state byte 2 through the shared handle at 120. The 0.1 at 5a87a35
  reaches the timer constructor as zero seconds and 100,000,000 ns.
  After the timer, 5a850e2 releases the receiver. The drop path at
  5969290 also drains abandoned slots, including a lagged receiver.
  The subsequent cache release and candidate selection are static
  references at 5a85107 and 5a85126.

## Boundaries

[Schedules](schedules.py) use t for Tx, b for Block without attachment
owner, a for Block with owner, p and q for two polling tasks, c for
producer close and x for receiver cancellation. A suffix gives the
repeat count. Message indices start at zero. The Rust test compares the
full event order. Waker clones and drops are observed through reference
counts. The interpreter checks slot occupancy and owner references after
every schedule. The reconstructed single-receiver queue moves payloads
and counts loss on overwrite. It does not duplicate the shared library's
physical ring layout.

The fixture runs the original prologues, selects the successful connection
at 5a860f2, and starts each fresh receive at 5a86db9. It resumes pending
receives through the original state bytes. It supplies ordinary TLS poll
state, task callbacks, time, allocator, error and reporting endpoints.
It starts each producer operation at the prepared send or sender release
boundary. Synthetic owners have one inspection reference. Delivery stops
at 5a8724f and releases the delivered pair separately. The closed path
stops before freeing the inspected shared allocation. The byte locks use
Capstone's decoded operands with the existing interpreter's compare and
exchange semantics. An initial fixture reused the allocator's ID map.
The final fixture separates owner IDs. The partial-drain scripts now
issue enough polls to consume every remaining row. A forced early
reconnect also needed a populated candidate-state pointer.

The caller handles the socket deadline, status update, wait and new peer
selection. The 100 ms value is exposed separately. The schedules cover
one sender and one receiver, uncontended locks and two explicit races.
Actual executor timing, general multi-receiver broadcast, allocation
failures, arbitrary contention and final destructor graphs remain open.
No target bytes were masked or credited. The original identity, call,
data, relocation and whole-ELF gates remain open.

## Reproduce

Run from the repository root with cached inputs and fresh build directories.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-nv-channel
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/verify.py"
for n in 41 42; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime \
    --test gossip_checkpoint --test gossip_batch
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

