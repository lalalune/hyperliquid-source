# RE-012-peer-ingress · Socket lifetime during admission and redial

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `07389d17ac5f8da3f33d29b1b5b400b7c3872062`, unchanged sources
through `14dacee83ea41fff3211b3ba1358e1788b89c872`. Components hl-node
and net-utils. Does a pending socket block another callback, when does a
failed greeting release its socket, and which RPCs retry a failed dial?

## Observations

All addresses are linked ELF virtual addresses. The [log](callbacks.log)
contains selected bytes, source hashes and source-built test results.

* [RPC dispatch](../RE-012-node115-gossip-rpc-dispatch/README.md) at
  0x5a5e392 supplies 16 global and two per-IP slots. The reserved pool
  also has two per IP. At 0x5a6000b the worker charges one against 1000,
  then acquires at 0x5a60136 and passes the permits to the child at
  0x5a601ff. Rechecked all 57 operand bindings, 44 byte samples and 23
  FDEs. The request limit at 0x5a60f4d is 1000 bytes.
* The [live connector](../RE-012-node115-gossip-outbound-candidates/greeting-redial/README.md)
  calls 0x5a50650 at 0x5a66fb1 on a decode error. Only then does it
  store 2.0 at 0x5a66fbe and enter the wait. Both connector traces
  match after changing the Capstone version in the first line from
  5.0.7 to 4.0.2. No instruction bytes or operands masked.
* The [local checkpoint poll](../RE-012-node115-local-status-round/README.md)
  sets tag 2 at 0x2adee34 and calls 0x2ae0100 at 0x2adee64. The ten-second
  timer at 0x2ae0175 covers the child called at 0x2ae0454. This is the
  same [dial loop](peers-dial.md) as Peers. The 1,466 local scenarios,
  15 branch controls and 1,834 instructions match the saved record.
  The separate verification poll reproduced 942 rows and 27 control
  outcomes, including the four unchanged controls.

## Inferred integration

The opt-in observer and bootstrap listener in `observe/callbacks.rs`
uses the existing GossipLimits for the selected peer on 4002. The accept
loop takes a permit before spawning each exchange. It lives through the
write and returns on error, timeout or shutdown. An unselected source
gets no reply. Only Peers receives a response, an empty list. The 4001
connect check remains separate. The five-second callback timeout,
per-attempt listener lifetime, filtering and diagnostics are local policy.

The reader in `observe.rs` consumes the admitted FramedTcpStream using
an additive accessor in `net-utils/src/tcp.rs`. This removes the duplicate
descriptor that kept the last failed dial open during sleep. There is no
buffer to transfer. The shared RPC adapter in `observe/discovery.rs`
now retries refused Status dials too, including the read-only observer.
Each sleep and the single framed exchange use the original deadline.
No changes to block queries, quorum admission, codecs or matched routines.

## Evidence

Change types: non-ui

Proof of change: The serial listener timed out with a partial header and
a complete second request. The new test also checks rejection of a third
socket, invalid bodies, a 1,001-byte declaration, permit reuse and runtime
shutdown. The observer process previously closed a failed greeting at
2.006 seconds. On Linux it closed at 4.845 ms and retried at 2.010 s,
then read two fragmented payloads. Previously a refused status dial exited
immediately. The Linux child reached a late listener at 2.278 s, sent
one request and did not replay it on EOF. Wall times include scheduling.

Test results: 56 hl-node tests on macOS including both heavy cases,
41 node-runtime tests, 104 net-utils tests with async TCP and 47 Python
tests passed. The Linux x86-64 QEMU run passed 36 tests including two
source-built nodes exchanging a block over loopback. It skipped the
separate heavy RocksDB unit. The [build settings](state-peers.md) use
Zig 0.14.1 with `-fwrapv` for jemalloc, applied here by the C wrapper.
The initial cross build overlapped the accessor change. Rebuilding the
transport and application together resolved the missing method.

Runtime logs: [Transcripts](callbacks.log) omit compiler chatter, repeated
synthetic freeze warnings and blank lines. Checkout paths, ephemeral
loopback ports and public peer addresses are normalized. With the socket
changes and before the Status change, a bound Testnet observer decoded
eight Peers entries and queued four. All six TCP connections opened.
No incoming source was logged on either listener. All six greetings
timed out. The final Linux build read Testnet heights 827655183 and
827656964 and rejected a synthetic stale checkpoint without changing it.
Status does not authenticate height, admission or block delivery.

## Source digest and integration repeat

The first `make verify` rejected the changed TCP source hash pinned by
[the rate packet](../RE-012-i3911-rate-charge-replay/README.md).
Excluding only the six new lines reproduced the complete 32,885-byte
file with its original digest, recorded in the log. Replayed the rate
packet's `verify.py` on #115. All 78 rows matched and 11 controls were
rejected. Updated only the local source digest in its manifest. The
original records, vectors and negative results are unchanged.

With `--all-features --lib --test rate_buckets --test rate_charge_115
--test tcp_receive_traffic` in net-utils, 178 library cases passed on macOS.
Four client cases failed on the refused socket path, including a timeout
where the Linux replay expects errno 111. All 12 separate rate and traffic
tests passed there. In the Linux x86-64 guest all 184 library and 12
integration tests passed with the same flags. No fixture or expectation
was changed.

After merging base `9fd09eea82b871c4de3fbf037a84cbb3a5f28105`,
rebuilt both binaries and repeated 54 host cases without the two heavy
cases and 11 guest cases (callback unit, Peers retry and all observer
processes). Both runs passed. See the last section of the log.

## Reproduction

Run at the repository root. The static checks read the pinned image.
The live observer commands below require authorized networking.

```sh
p=research/work-items/RE-012-node115
for part in greeting-redial live-deadline; do
  d="$p-gossip-outbound-candidates/$part"
  python3 -B "$d/trace.py" | sed '1s/Capstone 5.0.7/Capstone 4.0.2/' | cmp - "$d/target.log"
done
(cd "$p-gossip-rpc-dispatch" && python3 -B - <<'PY'
import json
from verify import HERE, bindings, load_image
saved = json.loads((HERE/'records.json').read_text())
assert all(saved[k] == v for k,v in bindings(load_image()).items())
PY
)
(cd "$p-local-status-round" && python3 -B - <<'PY'
import json
from verify import HERE, inspect, load_image
record, _ = inspect(load_image())
assert json.loads(json.dumps(record)) == json.loads((HERE/'records.json').read_text())
PY
)
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip --test sync_gossip --test observe_gossip \
  --test verify_gossip --test gossip_override --test nonvalidator_startup \
  -- --include-ignored --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test gossip_rpc --test gossip_listener_replies --test verify_peer \
  --test gossip_candidates --test gossip_retry_deadline --test connections_and_local_state \
  -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/net-utils/Cargo.toml \
  --features async-tcp --lib --test frame_reader_replay_115 --test frame_writer_replay_115 \
  --test tcp_receive_traffic --test gossip_status_tags -- --test-threads=1
python3 -B tools/run_tests.py --only test_verify_peer_115.py test_gossip_rpc_request_115.py \
  test_gossip_rpc_connections_local_state_115.py test_nonvalidator_catchup_115.py
hl-node --chain Testnet run-non-validator --observe-gossip 1 --gossip-bind "$LOCAL_IPV4" --discover-gossip
hl-node --chain Testnet run-non-validator --observe-gossip watch --gossip-release active
```

No captured execution, byte-equivalence claim or milestone credit.
Still open are exact scheduling, persistent admission state between
attempts and public checkpoint and block transfer. The next live check
needs a host with confirmed inbound reachability on both callback ports.
