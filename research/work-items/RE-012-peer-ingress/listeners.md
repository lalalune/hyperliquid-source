# RE-012-peer-ingress · Return checks across outbound socket changes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `hl-node`. Base `367cdf6228725d8f2c48c7d0084b27dbfccbd31c`,
unchanged upstream `src` through `c58010fb69a2aa04ecfdff5c659e59b5b7aef0f4`.
The [transcript](listeners.log) identifies source and executable hashes.
The question left by [callback admission](callbacks.md) was whether closing
a failed or completed outbound socket should also clear inbound checks.

## Observations

* The [RPC listener](../RE-012-node115-gossip-rpc-dispatch/README.md)
  runs at 0x5a5e290..0x5a60a43. The 60-second request counter constructor
  at 0x5a5e353..0x5a5e358 and the two pool constructors at 0x5a5e384
  through 0x5a5e3c6 precede admission. The ordinary pool takes 16 and 2,
  the reserved pool 2 and 2. 0x5a6000b..0x5a60018 charges one against
  1000. 0x5a60136 acquires the permits copied at 0x5a601ff..0x5a6021a.
  The paths through 0x5a605f5 and 0x5a6060a rejoin at 0x5a60612.
  Both 0x5a60625 and 0x5a60632 go to 0x5a60032, then 0x5a60080
  jumps back to 0x5a5f652 without repeating those constructors.
* [Peer verification](../RE-012-node115-gossip-verify-peer/README.md)
  at 0x2ae0920 is used for admission and periodic checks. It asks for
  Peers on 4002 and then connects to 4001. The separate
  [outbound connector](../RE-012-node115-gossip-outbound-candidates/live-deadline/README.md)
  at 0x5a64aa0 can end its own greeting attempt in five seconds.
  Its socket lifetime does not bound a peer's ten-second RPC dial loop.
* Recomputed [bind](../RE-012-node115-listen-bind/README.md) records
  and RPC dispatch bindings directly on the target. Both outbound traces
  matched after replacing only the first line's Capstone 5.0.7 version
  with 4.0.2. No instruction bytes masked. Addresses are linked VAs.
  The selected edges establish reuse inside the listener. They do not
  establish complete task scheduling or exact shutdown order.

## INFERRED integration

The explicit `--gossip-bind` path in `observe.rs` and `observe/bootstrap.rs`
now owns one runtime and one listener pair until command exit. Closing an
outbound connection still frees that descriptor before a retry. The
callback tasks and existing `GossipLimits` in `observe/callbacks.rs`
survive discovery, waits, checkpoint admission and reconnects. Neither
listener starts for dry runs or unbound commands.

The first state or live dial selects the source IP for return checks.
Reselecting it preserves incomplete reads. Selecting a new address
invalidates pending checks, even on a subsequent switch back. The only
RPC answer remains an empty Peers list. Port 4001 accepts and closes.
The command lifetime, source restriction and five-second exchange cap
are local integration choices. No matched routine, codec, trust input
or block admission rule changed.

## Evidence

Change types: non-ui

Proof of change: Ran the Linux discovery, same-IP reconnect and state
handoff cases on the prior implementation with the new tests first.
The application hash matches [the previous build](clock.log). Discovery
and handoff failed with errno 111. Reconnect saw EOF inside a partial
request. After the fix the original peer received a reply while discovery
was pending. Only the selected referral received one after switching,
and its payload was read. Both ports closed at command exit. The reconnect
completed the original RPC. The state peer received its reply between
state-socket EOF and live admission. The handoff fixture supplies a
synthetic startup vote result. The separate listener test uses two
reconstructed endpoints and checks both ports before block delivery.

Test results: On macOS arm64 all 61 focused node tests, 507 node library
tests and 41 runtime tests passed. All 57 focused Python tests passed.
On Linux x86-64 under QEMU the seven test executables passed 68 cases.
The two excluded large tests also passed separately. The large state
frame exceeded the default limit, then failed quorum with a raised
limit. The database case reopened 135 contract rows and checked their
hashes.

The earlier repository-wide `make test` run stopped in file 101 of
6284. Rechecked its four failing files separately. The two closure suites
passed. A native macOS object was rejected as unsupported ELF64. Repeating
the field serializer rebuild with Rust 1.95.0 explicitly targeting
`x86_64-unknown-linux-gnu` passed. A relocation rerun overlapped a registry
update and reported a changed digest. The isolated repeat at
`b19ba310deaad6258fbdc50f4f343abfc5004c39` passed. No fixtures changed.
These checks do not establish a full repository pass.

Runtime logs: [Selected unmasked instructions, before and after tests,
and Testnet sessions](listeners.log). Blank lines, build warnings and
unrelated test output are omitted. Build paths, ephemeral loopback ports
and public peer IPs are normalized. Peer aliases are local to a run.

The Linux binary read Testnet heights 827732757 and 827737371 before
and after the local suite. The reported fork version 1634 agreed with
signed release 1340. The bound startup dry run recognized signed policy
16 with 92 signers. On macOS the first bound run opened TCP to both
roots but received no live greeting. With discovery enabled one Peers
reply decoded eight entries and added four. All six candidates connected
over TCP and timed out at the greeting. Neither run logged an inbound
connection. These observations do not identify where the return path
stopped or authenticate the reported heights.

## Reproduction

Use [the Linux build settings](startup.md) with the [jemalloc flags](state-peers.md),
Rust 1.95.0, Zig 0.14.1 and the pinned Debian guest. C wrapper adds
`-fwrapv` for jemalloc. Source-built tests only. No captured execution.

```sh
d=research/work-items/RE-012-node115
(cd "$d-listen-bind" && python3 -B - <<'PY'
from proof import native, image, HERE
import json
assert json.loads(json.dumps(native(image()))) == json.loads((HERE/'records.json').read_text())['native']
PY
)
(cd "$d-gossip-rpc-dispatch" && python3 -B - <<'PY'
from verify import HERE, bindings, load_image
import json
saved = json.loads((HERE/'records.json').read_text())
assert all(saved[k] == v for k,v in bindings(load_image()).items())
PY
)
for part in greeting-redial live-deadline; do
  t="$d-gossip-outbound-candidates/$part"
  python3 -B "$t/trace.py" | sed '1s/Capstone 5.0.7/Capstone 4.0.2/' | cmp - "$t/target.log"
done
gobjdump -d -w -Mintel --start-address=0x5a5e290 --stop-address=0x5a60a43 artifacts/node/115/hl-node
python3 -B tools/run_tests.py --only test_verify_peer_115.py test_gossip_rpc_request_115.py \
  test_gossip_rpc_connections_local_state_115.py test_nonvalidator_catchup_115.py \
  test_node115_listen_bind_delay.py test_node115_listen_bind_current.py
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test gossip_rpc --test gossip_listener_replies --test verify_peer \
  --test gossip_candidates --test gossip_retry_deadline --test connections_and_local_state \
  -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node \
  --test observe_gossip --test bootstrap_gossip --test sync_gossip --test verify_gossip \
  --test gossip_override --test nonvalidator_startup -- --include-ignored --test-threads=1 --nocapture
```

The ABCI reruns used `python3 -B tools/run_tests.py --only` with
`test_abci_call_target_closure_115.py`, `test_abci_closure_115.py`,
`test_abci_i3923_field_serializers_wave1_115.py` and
`test_abci_i3923_relocations_115.py`, then the same runner for each
of the last two alone. For the field serializer rerun a temporary
compiler wrapper mapped `rustc +1.95.0` to
`rustc +1.95.0 --target x86_64-unknown-linux-gnu`.

For Linux add `--no-run --target x86_64-unknown-linux-gnu` to the last
Cargo invocation and omit arguments after `--`. Preserve the application
path expected by the tests. In QEMU run each test executable with
`--test-threads=1 --nocapture`, then the bin and bootstrap executables
again with `--ignored` and networking disabled. For the before run
apply just the new observer tests and the added check in the handoff
fixture to the base. Filter on `callbacks_cover_discovery`,
`only_the_selected_root` and `published_snapshot_releases`.

Authorized read-only Testnet checks with the signed metadata in the
working directory and no root override used the following commands.
The watcher uses no listeners. The last two commands open
both callback ports.

```sh
hl-node --chain Testnet run-non-validator --observe-gossip status --gossip-release 1340
hl-node --chain Testnet run-non-validator --bootstrap-gossip snapshot --gossip-bind 0.0.0.0 --gossip-release 1340 --verify-batches 2 --dry-run
hl-node --chain Testnet run-non-validator --observe-gossip watch --gossip-release active
hl-node --chain Testnet run-non-validator --observe-gossip 1 --gossip-bind 0.0.0.0
hl-node --chain Testnet run-non-validator --observe-gossip 1 --gossip-bind 0.0.0.0 --discover-gossip
```

Public admission, checkpoint delivery and verified public block sync
remain open. No binary-equivalence or component gate credit.
