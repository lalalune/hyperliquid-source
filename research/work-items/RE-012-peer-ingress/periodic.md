# RE-012-peer-ingress · Registered peers and periodic checks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `hl-node`, starting at `3b8d9bcd66305217463e529ed8a1be41cbd135b3`.
Upstream `src` unchanged through `71b39c1c76801cecf8903ebaaf6ad54639212cba`.
The [previous listener work](listeners.md) kept return checks available.
Could the reconstructed sender use them to update the peer list?

## Observations

* The [registered handler](../RE-012-node115-gossip-listener-policy/README.md)
  checks the peer at 0x2acd8c1 or 0x2ad17db. Selector 4 bypasses admission.
  0x4fac752 rejects a third stream and 0x4fac758 increments the count of
  an accepted stream. The verified bit is still clear on a new row.
* [Ten-second ticks](../RE-008-lu-unfold-state-115/README.md) reach
  0x2ad028b and 0x2ad42b3. These also call the
  [two-stage verifier](../RE-012-node115-gossip-verify-peer/README.md)
  at 0x2ae0920. Result 0x45 suspends, 0x44 succeeds and other completed
  results fail. The first successful tick on a stream calls through
  0x64e7340 at 0x2ad032c or 0x2ad4354. The counter at +0x1250 saturates.
  The writer releases its lock before updating the table. 0x4fac629
  writes one at +8 on a hit. At 0x4fb5371..0x4fb5383 a release with
  a previous count of two keeps the other stream's row.
* Repeated the [child peer](../RE-012-node115-gossip-child-verified/README.md)
  static replay on both handlers. All 1,392 cases matched the saved
  TSV, covering 57,330 entries, 464 reports and 404,402 wire bytes.
  All 200 boundary cases and 27 mutations matched the records.
  This replay used no compiled clients. The source-built client checks
  below are independent. No target execution or byte masks.

## INFERRED integration

In `src/hl-node/src/loopback_sync.rs`, the registered local server uses
the IP of its accepted socket for the Peers RPC and the connect-only
4001 check. This models separate hosts on one loopback interface.
Both endpoints must be loopback. The public observer still restricts
callbacks to its selected peer.

One connection log shares the existing registry table with the RPC
reader. Only the local server with stakes creates it. With a data
directory named `data`, the writer uses `node_logs/gossip_connections`
beneath it. Other names get the writer's `data/` prefix inside that
directory. The directory name must be UTF-8. Only the first-success
writer is integrated here. Full greeting and disconnect logging remain
open.

Each live stream polls the existing `ChildPeerChecks::run` on its
connection thread, including while waiting for a message. The timer
uses the local polling adapter. Idle scheduling can add a 100 ms poll
interval, and blocking I/O can delay a check. No registry lock is held
over a dial. On failure the normal disconnect path releases just this
stream. The Peers field called `is_validator` by the wire crate carries
a connectivity flag. It supplies no voting or validator authority.
No change to target-matched registry, verification, transport or
consensus code.

## Evidence

Change types: non-ui

Proof of change: Before the fix a server on a distinct address sent
its callback from the default loopback IP. The selected-source filter
ignored it and the greeting expired. A second control saw an unverified
row but no periodic RPC within 12 seconds. With the fix the selected
server admitted an observer and delivered a block. The wire reply
showed one unverified connection, then one verified connection after
the first recheck. An invalid reply at the next check closed the
stream, removed the row and made no second dial. Repeated both cases
with explicit assertions on the source of each return connection.

Test results: The Linux x86-64 QEMU guest passed 28 process tests,
including two nodes following one another, a 210-block checkpoint,
a corrupted record, reconnect, and the exit after an invalid live block.
The focused pair passed again with the source-IP assertions. On macOS
arm64 548 hl-node tests passed including the separate large case. All
45 focused runtime tests and 47 Python tests passed. The previous
[repository-wide run](listeners.md) was incomplete. No full-suite
pass is inferred.

After incorporating the action-dispatch change at base
`96a75c6924ca8f6769412090f25181388f719173`, rebuilt both applications.
On Linux all 11 observer cases and recovery of round one from the same
admitting peer passed. On macOS the repeat passed 534 tests, including
the large database unit case. The integration head
`e8ce11ad1f10e566443b8a9cbbf3703e99f0e7ee` added comparison records
without changing `src`.

Runtime logs: [Pinned inputs, selected instructions, original failures,
successful repeats and public observations](periodic.log). Build logs,
unrelated tests, extra checkpoint output and blank lines are omitted.
Local paths and public addresses are normalized. Final Linux Testnet
status reads returned heights 827756355 and 827757278 and reported
hardfork 1634, matching signed release 1340. The native live attempt
again connected to both Testnet roots but timed out before either
greeting. Neither listener logged a return connection. Status does
not establish public block delivery.

## Reproduction

From the repository root, use the [startup](startup.md) and
[allocator](state-peers.md) settings for Linux. The compiler is
Rust 1.95.0 with Zig 0.14.1 for the cross build. All test keys and
states are synthetic. No chain actions or imported private keys.

```sh
for f in 2accee0 2ad0db0 4fac470 4fac710 4fb52e0; do
  stop=$(awk -v f="0x$f" '$1==f{print $2}' work/index/node-115-fde.tsv)
  gobjdump -d -w -Mintel --start-address=0x$f --stop-address="$stop" artifacts/node/115/hl-node
done
(cd research/work-items/RE-012-node115-gossip-child-verified;python3 -B -u - <<'PY'
from verify import HERE, x, context, replay, controls, boundaries, json
saved=json.loads((HERE/'records.json').read_text())
im=x.load_image()
assert x.SHA256 == saved['target_sha256']
print("target",x.SHA256)
proof=context(im)
assert all(saved[k]==json.loads(json.dumps(v)) for k,v in proof.items())
edges=boundaries(im)
assert json.loads(json.dumps(edges))==saved["limits"]
print("verified",len(edges),"limits",list(proof))
info,tsv,reference,m=replay(im,[])
assert tsv == (HERE/'cases.tsv').read_text()
assert all(saved[k]==v for k,v in info.items())
print("static only",info)
res=controls(im,reference)
assert json.loads(json.dumps(res))==saved['edits']
print("mutations",len(res))
PY
)
python3 -B tools/run_tests.py --only test_verify_peer_115.py test_lu_unfold_state_115.py \
  test_gossip_rpc_request_115.py test_gossip_rpc_connections_local_state_115.py
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test gossip_disconnect --test gossip_verification --test gossip_rpc \
  --test gossip_listener_replies --test verify_peer --test gossip_candidates \
  --test gossip_retry_deadline --test connections_and_local_state -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --bin hl-node --test observe_gossip --test sync_gossip --test offline_run \
  --test nonvalidator_startup -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node -- --ignored --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --no-run --target x86_64-unknown-linux-gnu --test observe_gossip --test sync_gossip \
  --test live_stream_processes --test live_stream_exit --test client_records_processes
```

In the Linux guest, run each executable with `--test-threads=1 --nocapture`
and preserve the application path used by Cargo. To repeat the two
observer tests alone, append `the_reconstructed_listener_admits
periodic_checks_publish`. The first two runs predate the final three
source-IP assertions in the periodic fixture. For the negative run use
the base implementation with the observer test patch minus those three
assertions, so the unbound verifier can reach the missing tick. The
positive repeat includes those assertions and the same application SHA.

For the integration repeat the Linux build used only
`--test observe_gossip --test sync_gossip`. Run the entire former and
filter the latter with
`admitted_receiver_recovers_round_one_from_the_same_reconstructed_peer`.
On macOS use `--lib --bin hl-node --test observe_gossip --test sync_gossip`
and `-- --include-ignored --test-threads=1 --nocapture`.

With public networking authorized, the additional commands were

```sh
hl-node --chain Testnet run-non-validator --observe-gossip status --gossip-release 1340
hl-node --chain Testnet run-non-validator --bootstrap-gossip snapshot --gossip-bind 0.0.0.0 --gossip-release 1340 --verify-batches 2 --dry-run
hl-node --chain Testnet run-non-validator --observe-gossip watch --gossip-release active
hl-node --chain Testnet run-non-validator --observe-gossip 1 --gossip-bind 0.0.0.0
```

The signed metadata and signer map were present locally. No whole-ELF
match, public admission or reconstruction gate is claimed.
