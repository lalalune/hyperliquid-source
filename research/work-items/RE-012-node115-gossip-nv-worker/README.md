# RE-012 · Which peer does the non-validator worker choose after a failure?

Component `node-runtime`, Linux x86-64 node #115, ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui

Proof of change: [NvStream::forward_client_blocks](../../../src/node-runtime/src/peer_sync/worker.rs)
connects [the candidate queue and greeting](../../../src/node-runtime/src/peer_sync/candidates.rs)
to the [connected receiver](../RE-012-node115-gossip-nv-reconnect/).
[Exports](../../../src/node-runtime/src/peer_sync.rs) expose the peer I/O
contract on Unix. [The application](../../../src/hl-node/src/gossip.rs)
supplies its existing execution-snapshot verifier to the entire worker.

Test results: [The comparison](../../../src/node-runtime/tests/nv_bootstrap/worker.rs)
matched 404 schedules with 788 live sessions, 1,544 attempts, 1,800 random
draws, 576 discovery requests, 756 retry timers and 384 reader closures.
Each of the 404 schedules ends with a failed block publication to a
closed receiver. Thirteen mutation cases across twelve sites changed
the observation, including a bounds panic at 5646185 in the second
shuffle of a modified loop. Each fresh release build passed 30 tests.
The six paired executables and archive code members matched. Metadata
members and hence complete archives differed.

Runtime logs: [Validation output](validation.txt), [static schedules](decisions.tsv),
[instruction and FDE records with controls](records.json), [loopback
inputs](frames.tsv). The earlier repository-wide run had failures.
All networking used ephemeral IPv4 loopback endpoints. No captured
process, public network, private key or chain operation was used.

## What the selected code establishes

* 5a826df..5a826f1 and 5a8511a..5a8512c select the same two entries.
  The override branch takes the write guard and polls the tracker at
  5a84ae9. The snapshot starts under a read guard at 5a84b9d or
  directly at 5a84c60 for fixed roots. The copy includes discovery,
  split broadcast and chain bytes. 5a84dba subtracts the reader count
  before any network operation. The short queues in this trace exercise
  both the root copy and the later refill from that same copy.
* [The candidate study](../RE-012-node115-gossip-outbound-candidates/)
  describes the multiply-and-reject draw and four-byte circular swaps.
  Here 5646050 and 5a8a350 run within the search. The shared handle at
  future+120 is advanced by 16 at 5a84de6 and saved at future+278.
  5a85664..5a85669 write byte 0 and the selected IPv4 word under the
  byte lock. 5a856d1 calls the connector after releasing it. The
  successful entry carries the selected IP through 5a860ec into the
  receiver. The exposed callbacks represent observed writes. Names for
  these states and any other variants of the shared field remain inferred.
* Connector failure and incompatible greeting converge at 5a85994.
  5a859aa writes 2 under the same lock before the discovery flag test.
  A query receives the failed IP at 5a85a2c. 5a85b05 and 5a85b32 test
  the reply. 5acbae0 filters the supplied normalized rows, and 5a8671f
  appends selected words without deduplicating across searches of the
  same queue. Discovery failure also takes the five-second delay.
  5a86a00 loads binary64 5.0 and 5a86a25 polls the timer. 5a86a77
  resumes at the shuffle. No snapshot is refreshed on this edge.
* Connect, discovery and retry timer suspend in outer state 3, with
  internal selectors 3, 4 and 5. A reader closure waits 100 ms in
  state 7 when pending. Only after receiver and cache cleanup does the
  worker select the next snapshot. The two waits are independent.
* The [Rust fixture](../../../src/node-runtime/tests/nv_bootstrap.rs)
  writes the second override during the first dial. It advances the
  supplied clock six seconds on the next search. Fixed searches require
  no file check. The comparison checks externally visible order, poll
  counts, actual IPv4 choices, flags, handoffs and delays. It excludes
  internal snapshot and destruction markers. The [application test](../../../src/hl-node/tests/gossip_batch/worker.rs)
  runs three live greetings, including a refusal, and two concurrent
  readers in successive sessions. Each receives two transactions and a
  proof-bearing Block without an attachment owner. Both sessions fetch
  the missing parent over a separate framed RPC connection. A rejected
  transaction sink leaves the cache intact. The first batch fails signer
  admission. The next encounters a closed execution queue. No block is
  published, and the last sent round stays at 41.

## Limits

[The interpreter](search.py) supplies prepared snapshots at the tracker
call, a prefilled TLS random buffer, connector results, normalized
discovery maps or RPC failures, and timer readiness. [Scenarios](plans.py)
use zero or one pending poll per asynchronous input. The lock xadd is
decoded locally and evaluated without contention. Socket creation,
reader launch, final task destruction, formatting, and some destructors
are hook boundaries. The RPC error and incompatible greeting are synthetic
inputs to the caller. [Frame generation](frames.py) uses independent
wire fixtures. The application test uses the real reconstructed codecs,
reader threads and signature recovery with simulated timers. No production
scheduler, live network behavior, or machine-code equivalence is claimed.
A malformed empty snapshot exposes `EmptySnapshot` to the caller. The
native empty queue would keep refilling without changing the snapshot.

## Reproduce

```sh
p=research/work-items/RE-012-node115-gossip-nv-worker
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
mkdir -p "$d/offline-home"
for n in 92 93; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime \
    --test gossip_checkpoint --test gossip_batch
make reproduce
make verify catalogue-check
```
