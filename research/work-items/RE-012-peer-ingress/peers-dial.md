# RE-012-peer-ingress · Peers RPC connection retry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Base `2cb8aa57670244b99e58ee8e4c820de43def8121`,
unchanged sources through `7a9420ce44ef88d93ebc7e0506c6ae2fd0c0a49a`.
When the root's RPC service is temporarily unavailable, does startup
lose the referral opportunity, and can the node send the request twice?

## Target and implementation

[Startup](state-peers.md) constructs Peers and calls 0x2ae0100 at
0x2adacc4. The [shared RPC replay](../RE-012-node115-gossip-verify-peer/README.md)
checks the first dial on 4002, the bound initialized at 0x2b69f80,
the two-second sleep with resume at 0x2b6a2c5, and the ten-second
outer timer. Write, read and decoder errors end the request. ELF VAs
are relative to the original image before load bias.

Reproduced the 80-case caller projection with `cmp`. For the shared
child, replay the existing interpreter from its packet directory with
Python 3 and Capstone 5.0.7. The output matches all 942 rows and all
27 saved mutation outcomes, including the four unchanged controls.
The replay supplies synthetic scheduler decisions. It covers a separate
verification caller's second dial. Discovery consumes the Peers result
and performs no such verification dial.

```sh
cd research/work-items/RE-012-node115-gossip-verify-peer
python3 -B - <<'PY'
import json
from verify import HERE, Poll, mutations, run, x
image = x.load_image()
rows, _ = run(Poll(image))
assert ''.join('\t'.join(map(str, row)) + '\n' for row in rows) == (HERE/'cases.tsv').read_text()
assert json.loads(json.dumps(mutations(image, Poll(image)))) == json.loads((HERE/'records.json').read_text())['controls']
PY
```

The inferred blocking adapter in `src/hl-node/src/observe.rs` and
`observe/discovery.rs` applies this to opt-in Peers requests after
startup or live failure. Each new dial gets the remaining duration,
uses the original local bind and can sleep only until the deadline.
Only the first connected socket enters the framed exchange, with the
same absolute deadline. The status and block callers remain unchanged.
Blocking timer granularity, readiness exactly at expiry, diagnostics
and exact machine code remain open. No captured execution, registry
addition or milestone credit.

## Evidence

Change types: non-ui

Proof of change: [Control and test transcripts](peers-dial.log) include
the before and after source binary hashes. Use a fresh Testnet directory
with one loopback root, split and try_new_peers enabled. Run
`--bootstrap-gossip snapshot --discover-gossip`. After reading the
state greeting on 4001, send the framed body 04 and start listening
on 4002 after 400 ms. The previous build missed the listener. The new
build sent frame 000000010001 at 2.005 s. The test server answered
00000002000100, an empty collection. With 4002 kept closed the client
reported five failed dials and stopped at 10.009 s. No state was saved.

Runtime logs: The process regression in `tests/bootstrap_gossip.rs`
starts listening after the first refused dial, takes one request and
closes without a reply. It checks the accept queue again after process
exit. An earlier macOS fixture reserved 4002 without listening and took
9.807 s. The final test leaves it closed to elicit immediate refusal.
The Linux request arrived at 2.008 s. With only 125 ms left, the
Linux unit test returned at 125.878 ms. Paths, public IPs and ephemeral
loopback ports are normalized in the log.

Test results: 53 host binary/process tests and 19 runtime tests,
47 Python checks and 35 Linux x86-64 tests passed. The Linux run uses
the [same cross-compiler and allocator settings](state-peers.md).
It included the large greeting test, skipped the separate heavy RocksDB
unit and observed Testnet status at 827639951 and 827641691. The
host skipped both heavy tests in this repeat. The previous build
ran both on the host. These status values remain unauthenticated.
No public state or block delivery is inferred.

```sh
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip --test sync_gossip --test observe_gossip \
  --test verify_gossip --test gossip_override --test nonvalidator_startup \
  -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test verify_peer --test gossip_candidates --test gossip_retry_deadline \
  -- --test-threads=1 --nocapture
python3 -B tools/run_tests.py --only test_verify_peer_115.py test_gossip_rpc_request_115.py \
  test_gossip_rpc_connections_local_state_115.py test_nonvalidator_catchup_115.py
```
