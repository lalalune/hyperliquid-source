# RE-012 · How does a live NV receiver fill a gap?

Component `node-runtime`, Linux x86-64 node #115. Every address is an
ELF VA in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Offline validation](validation.txt) records the revision and source hashes.

## Evidence

Change types: non-ui

Proof of change: [NvReplay](../../../src/node-runtime/src/peer_sync/bootstrap.rs)
now holds the incoming Block while it recovers earlier rounds through the
[typed RPC](../../../src/node-runtime/src/gossip_rpc/query.rs). Both sources
use the [NV receiver](../RE-012-node115-gossip-nv-delivery/) and the
[application's consensus check](../../../src/hl-node/src/gossip.rs).
[The application test](../../../src/hl-node/tests/gossip_batch.rs) starts with
the second row alone, serves the missing parent over loopback, observes the
requested range, resumes and rejects the invalid signer before publication.

Test results: The [runtime comparison](../../../src/node-runtime/tests/nv_bootstrap.rs)
passed 793 cases with 354 input bodies, 2,173 query descriptors and 4,283
successful response-row resumptions. Seventeen branch or conditional-move
inversions changed the observations. The loopback tests distinguish valid
other replies, peer rejection and corruption. The two fresh release builds
produced identical code objects and five identical test executables.
The rmeta members and hence the whole archives differed. The 115 runtime
and 28 selected application tests passed. The shared repository had
failures on the earlier broad run, including concurrent packet changes.

Runtime logs: [Offline output](validation.txt), [wire inputs](bodies.tsv),
[decisions and effects](decisions.tsv), [raw instructions, FDEs, locations,
digests and mutation results](records.json). No captured process, public
network, chain operation or private key was used.

## What the selected instructions establish

* At 5a87663 the unsigned comparison uses the selected QC parent against
  the buffered successor or last send. A lower parent reaches the old
  diagnostic and local success 68, skipping attachment lookup and delivery.
  The [identity gate](../RE-017-node115-replay-block-identity-gate/) has
  already succeeded. A timeout's own round can differ from its QC parent.
* The slot at 5a87a64 resolves to 4fad710. An existing attachment owner
  bypasses the cache. Otherwise header hashes drive the [ring lookup](../RE-017-node115-nonempty-missing-owner-ring/).
  The comparison exercises the actual 57f5ee0 search on wrapped rows,
  hit order, empty lists and the first missing digest. The helper's
  tag 28 carries that digest. The caller clears the live pair at 5a87cc1
  and still compares the saved parent at 5a87fbd. A missing payload thus
  permits recovery of earlier rows even when the live row is skipped.
* Equality proceeds to the live worker if a pair remains. A higher parent
  uses [the range calculation](../RE-014-bootstrap-range-rust-115/)
  through the local [binding](../../../src/node-runtime/wire/bootstrap/Cargo.toml).
  The lower input is the baseline plus one, saturated. A difference over
  30,000 between target and lower input reaches the cold call via 64df6b8
  at node/src/nv_stream.rs line 412 column 17. The Rust interface reports
  that exit separately. A gap of 30,001 is still admissible.
* The descriptor contains `node_bootstrap_query` and two inclusive bounds.
  The first chunk covers up to 100 coordinates. The copied timer at 458f40
  and the duration conversion give 300 seconds. 5a83698 reaches 5a6a640
  with the same range and peer. The inner `gossip_rpc_request` duration
  converts to 10 seconds at 5a6a7f4. The synchronous socket adapter shares
  the remaining inner budget across all transfers.
* A completed non-client result and a client error converge on decimal 50
  and the requested bounds at 5a83b30 and 5a839d0. The display at 564ae73
  uses both words. An outer RPC error propagates. The separate elapsed
  branch uses the format at 44af2d and tag 46. Successful replies can be
  empty. The cursor advances by 16 bytes per pair before 5a82d3c calls
  5a897e0. A failure drops the rest and bypasses the live row.
* The worker's success reaches 5a83cd5 with the location in Tokio's
  yield_now.rs line 55. The four future state bytes at offsets 1a5,
  223, 2c9 and 2d9 become 5, 3, 5 and 3. Re-entry at 5a82670 reloads the
  saved cursor and end. The comparison follows these resumptions through
  the actual dispatch tables, including the yield after the last row.
* The next request starts at the saturated successor of the prior upper
  bound, independent of how many rows arrived. 5a88433 only compares
  the actual updated receive round after all requested ranges are past.
  A short reply or an overshoot can reach the mismatch diagnostic with
  both rounds. Only equality allows the retained live pair to reach
  5a8438a. A target of u64::MAX keeps requesting the same final singleton.
  Two finite prefixes stop at the next descriptor. The Rust step returns
  control after every successful recovered row and between requests.

## Comparison boundary

[replay.py](replay.py) begins in the original prologue and selects
5a874fe once on synthetic identity-admitted input. Initial pending rows
use a power-of-two capacity of at least four. A first trial used a
one-row capacity and tripped the existing allocation observer's size
assertion. The corrected fixture follows the receiver's growth policy.
A Python module named cases also collided with the previous fixture,
so [streams.py](streams.py) supplies these inputs. Each body is a
ClientBlocks envelope for convenience. The prefix of the decoded vector
is pending, page sizes select following rows, and the last row is the
separate live Block. The owner field selects present data or the
number of cached attachments. The test compares results, lookup order,
query bounds, yields, sent rows, retained count and tail, and last send.

The interpreter substitutes the RPC result after observing its inner
deadline, and supplies clocks, TLS poll state, wakeup, reporting, elapsed
error rendering, destructor boundaries and the earlier delivery fixtures'
cryptographic and execution inputs. Loopback uses only the independently
rebuilt Rust transport. Socket timeout races, task scheduling, actual
cache population, full drop behavior, alternate tree internals and
interoperation with live peers remain outside this proof. No masks,
compiled target identity, call or relocation closure, whole-ELF match
or progress gate change are claimed.

## Reproduce

Run from the repository root with cached inputs and fresh build directories.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-nv-bootstrap
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/verify.py"
rustc +1.95.0 --edition 2021 -D warnings --test src/node115-bootstrap-range/lib.rs -o "$d/gap-range"
"$d/gap-range" --test-threads=1
for n in 35 36; do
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
