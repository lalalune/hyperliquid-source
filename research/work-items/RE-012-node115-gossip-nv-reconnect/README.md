# RE-012 · When does the non-validator receiver reconnect?

Component `node-runtime`, Linux x86-64 node #115. ELF addresses refer to
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui

Proof of change: [NvReceiver::forward](../../../src/node-runtime/src/peer_sync/reconnect.rs)
drives one successful live connection through [the channel](../../../src/node-runtime/src/peer_sync/channel.rs)
and [bootstrap](../../../src/node-runtime/src/peer_sync/bootstrap.rs).
A new query can suspend inside the same live input. Yielding after
delivery, disconnection reporting, the timer, and the lifetime of the
receiver all belong to that task. [Public exports](../../../src/node-runtime/src/peer_sync.rs)
and [test fixtures](../../../src/node-runtime/tests/nv_bootstrap.rs)
connect the existing session, execution and verification code.

Test results: [The Rust comparison](../../../src/node-runtime/tests/nv_bootstrap/reconnect.rs)
reproduced 611 schedules, 4,245 wakes and 861 suspensions of the reconnect
timer. All 253 additional sends during a suspended wait succeeded. Each
sender retained after cleanup saw a closed receiver. The 21 local
client-block send errors stopped without a timer. The other 590 runs
reached configuration selection, 278 override and 312 fixed. Eighteen
single-byte controls changed the result or events across 17 instruction
sites. Both fresh builds passed 29 focused tests each. The six pairs
of test executables and the runtime code members were identical. Archive
metadata differed.

Runtime logs: [Validation output](validation.txt), [observations](decisions.tsv)
and [machine records](records.json). The earlier shared repository-wide
run had failures. No captured binary execution, public network, private
keys or chain operations were used.

## Observations

* 5a860f2 resets the unconfirmed vector and the per-peer transaction
  cache after selection. 5a861b3 constructs the channel. Each schedule
  publishes a decoded Block through 5963aa0. The receiver takes the pair
  via 59d6520 and enters the identity check at 5a872c7. The projected
  parent drives the existing [replay analysis](../RE-012-node115-gossip-nv-bootstrap/).
* 5a83cd5 and 5a87d40 call through the same slot with the Tokio
  `yield_now.rs:55:9` location. A successful bootstrap row suspends in
  outer state 5. Page exhaustion can issue another request immediately.
  After the final success byte 68, 5a87870 takes the path through
  5a87cfc to state 6. This includes an old row and a skipped live row.
  On resumption 5a827e0..5a827f4 goes back to receive. The failed Tx
  path joins at 5a88a68, also established by the
  [session traces](../RE-012-node115-gossip-nv-session/).
* Other than 57, the observed error tags 1, 46, 47, 48 and 50 take the
  same reconnect path. The report uses 445ff6, the incoming round,
  peer IP and `node/src/nv_stream.rs:254:37`. The error owner drops at
  5a879f0. See also the [independent site checks](../RE-001-node115-peer-reconnect-boundary/).
  A drained broadcast reports reader closure and joins at 5a87a05.
* The byte lock at handle+16 protects the write of 2 at handle+104.
  5a87a35 loads binary64 0.1. The actual 5a2f550 conversion passes
  (0, 100000000) to the timer constructor. Pending stores state 7.
  On completion, 5a850e2 releases the receiver before 5a85107 drops
  the cache. 5a85126 selects 5a84ac8 or 5a84b4c for the next search.
* Tag 57 instead reaches 5a87d54. The warning references 93b9a1.
  5a87ec3 writes 2 before the error owner is released at 5a87ee0,
  followed by the receiver at 5a87eff and cache at 5a87f24.
  The straight-line cleanup continues to state 1 and return byte 0.
  The static replay stops before the final task owner releases.
  `NvDisconnect` names are inferred from this control flow.

## Boundaries and reproduction

[Worker](worker.py) composes the earlier broadcast and replay interpreters.
[Cases](cases.py) indexes the [bootstrap bodies](../RE-012-node115-gossip-nv-bootstrap/bodies.tsv)
and [scenario rows](../RE-012-node115-gossip-nv-bootstrap/decisions.tsv)
from zero. Only empty initial buffers are used. Absent attachments start
with a cold cache, including rows previously measured with a warm cache.
The greeting and reader launch are skipped. Synthetic owners supply one
decoded live pair, optional closure, ready RPC replies or failures,
execution state, signature outcomes, task wakeups, clocks and timers.
Thread-local polling uses the ordinary ready branch. The actual receive,
replay, result selection, timer conversion, resumed polls and receiver
cleanup run in the interpreter. Logging, error/cache destructors and
some downstream helpers are observed at call boundaries. The extra
send runs while the task is suspended. No lock contention is simulated.
The comparison tests status notification and the two dispositions.
Configuration acquisition, the next dial, and the timed socket reader
are outside this slice. The execution waiter remains synchronous.
Assertion and span exits surface as typed errors. No whole-task layout,
code identity, scheduling fairness or whole-node equivalence follows.

```sh
p=research/work-items/RE-012-node115-gossip-nv-reconnect
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
mkdir -p "$d/offline-home"
for n in 90 91; do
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
