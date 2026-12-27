# RE-012 #3927 · Listener dispatch and gossip admission records

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which peer, writer and count reach the hourly log between accept and admission?

## Evidence

Change types: non-ui

Proof of change: the [loopback regression](../../../src/hl-node/tests/loopback_peer_limits_and_failover.rs)
opens the registered listener with a synthetic epoch and connects from a different
local IPv4 address. It waits for the first line before sending any greeting.
At 10489757694 it times out. After the change it observes the client's IP
and then gets the expected kind 2 reply. [The accept loop](../../../src/hl-node/src/loopback_sync.rs)
now logs immediately before dispatch. [The listener](../../../src/node-runtime/src/connections.rs)
preserves the dial-back failure and passes the dispatch log to the
[connection writer](../../../src/node-runtime/src/gossip_rpc/child/verification.rs).
The original boolean callback entry points remain usable without a log.

Test results: [offline.log](offline.log) records the failing control and the
patched run based on dc33ebd2a2b. Six static tests and 30 focused Rust tests passed.
The [wire test](../../../src/node-runtime/tests/gossip_listener_replies.rs)
checks 21 rows from eight connections, timestamp decoding, flag polarity,
invalid boolean, quoted multiline error, callback order, peer claims, no quorum,
capacity, rate limiting and replies 2 through 5. The log counts one IP with two
streams and eight after seven distinct peers join. The initial compile attempts
found incompatible system OpenSSL 4 and a missing integer header in bundled
RocksDB. The log includes the failure excerpts, installed OpenSSL 3 paths
and process-local C++ flag used to rerun. No dependency changes.

Runtime logs: [offline.log](offline.log) preserves commands and test output
with build warnings omitted. Both Rust runs use only the reconstruction,
synthetic data, temporary directories and local sockets. No captured binary
execution, public peers, keys or chain activity. The repository-wide test
run also encountered missing ABCI registry rows in
`test_abci_apply_block_pair_115` at lines 285 and 325. This change makes
no window registry changes.

## Observed paths

The [operand export](sites.tsv) lists selected linked VAs and bytes.
[records.json](records.json) gives exclusive ends, digests and instruction
counts for 37 completely decoded FDEs. Capstone 5.0.7, x86-64 detail mode.
630 inspected instructions, with RIP references resolved and intra-function
jump destinations expressed as offsets in the explicit checks. The copy
walk retains direct register operations and marks resolved memcpy calls.

| Constructor | Poll | Accept record | Handler | Greeting record |
| --- | --- | --- | --- | --- |
| 0x2ad5600 | 0x2ad5980 | 0x2ad60e9 | 0x2accee0 | 0x2acd866 |
| 0x2ad5280 | 0x2ad6560 | 0x2ad6cc9 | 0x2ad0db0 | 0x2ad1760 |

* Each constructor increments the reference from [RDI+8] twice. Stack+0x48
  goes through a vector store to +0x128 and the other store goes to +0x150.
  The 0x340-byte copy starts at +0x80. Poll field +0xa8 supplies the initial
  record and handler+0x148. Field +0xd0 goes through poll+0x190, stack+0xf0
  and the 0xb0-byte copy from +0x48 to +0x228. At task base +0x190 this is
  field +0x140, the saved context at +0x98 plus 0xa8. The two references
  explain why the early checks and later duplicate report share the writer.
  See [startup](../RE-012-node115-gossip-child-verified/) and
  [constructor tables](../RE-001-node115-connection-captures/).
* 0x2afae20 places tag zero, four IPv4 bytes and a port at +0xa0, +0xa2
  and +0xa6. Copying from +8 to the return buffer at caller stack+0x370
  puts the IP at +0x40a. Result 2 suspends in state 3. A family word of
  one would drop the context and stream and repoll. The normal path writes
  the four bytes at record+16, releases the writer lock and stores the IP
  at handler+0x158. The two poll bodies are each 3,038 bytes.
* The 0x2ff8-byte task takes either scheduler branch. For each of four
  loaders the first copy lands at +0x3158, followed by 0x2ffc bytes from
  +0x3154 to +0xb4. Relative to the allocation copy at +0x80 the payload
  starts at +0x38. Each resolved table callback passes that offset to the
  corresponding handler. The role at +0x15c is separate from the wire flag.
* Each handler saves a context pointer and IP at +0x2b8 and +0x360.
  The first attempt to consume each source on copy failed. Both the third
  and fourth copies read the second destination. Keeping both live locations
  across four 0xf00 and two 0xf70 transfers gives +0x2150 and +0x21f8.
  The handler reloads the pointer at +0x2158 and the IP at +0x21fc.
  A decoded greeting copies the IP to +0x2200 and takes the low bit of
  the second result byte into +0x2206. The record precedes the selector,
  quorum, verification and admission decisions.
* In the registered handler, context+0x78 is handler+0x110, also the
  argument to the two-claim check at 0x2ad20da. Both counted paths call
  0x4fac6a0. Its read lock protects the word at allocation+0x30.
  [The table iterator](../RE-012-node115-node-runtime-peer-count-wave35/)
  uses this length in both ring and tree paths. [Admission](../RE-012-i3927-node-runtime-dec24-wave44/)
  separately counts unreserved peers. A second claim increments only
  the row value in 0x4fac710. This supports using total distinct IPs for
  the reported word, including reserved IPs.

| Registered call | Event | Fields after label |
| --- | --- | --- |
| 0x2ad6cc9 | handle_stream_connection | IPv4 string |
| 0x2ad163b | read failed | IPv4 string, error |
| 0x2ad1760 | decoded greeting | tagged IP, send_abci |
| 0x2ad1a63 | verification failed | tagged IP, error |
| 0x2ad1b56 | rate limited, reason 2 | tagged IP |
| 0x2ad1c3e | formatted rejection, reason 0 or 1 | tagged IP, count |
| 0x2ad1d5a | no quorum | tagged IP, count |
| 0x2ad2442 | duplicate claim | tagged IP |

The event shapes reuse [flag](../RE-012-i3911-gossip-flag-writers/),
[error](../RE-012-i3911-connection-close-reports/),
[pair](../RE-012-i3911-paired-report-writers/) and
[count](../RE-012-i3911-gossip-transfer-reports/) serializer findings.

## Reproduction and limits

Run from the repository root. The Rust environment and exact commands are
in the [log](offline.log). To reproduce the failure, apply only the
loopback test addition to 10489757694 and run the same filtered test.

```sh
p=research/work-items/RE-012-i3927-gossip-dispatch
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_gossip_dispatch_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [controls](../../../tests/test_node_runtime_gossip_dispatch_115.py)
alter in-memory operands for both constructor aliases, handler fields,
routes, timer copies, flag, reason, permit limit and count. Replay follows
one direct-edge copy path per handler. It does not prove every intervening
write, unwind path, scheduler outcome or serializer implementation.
No comparison masks, new matched windows or gate credits.

The implementation attaches the writer only to the registered loopback
port 4001 after its existing local permit check. Diagnostic strings come
from the reconstructed transports. Counts are sampled with the decision
so no registry guard is held during I/O. Native concurrent sampling may
see a different instant. Timer expiry, other services and full scheduler
equivalence remain outside this result.
