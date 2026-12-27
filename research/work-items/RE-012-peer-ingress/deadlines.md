# RE-012-peer-ingress · Peer checks and missing block connections

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components hl-node and node-runtime. Source base
`d96a7a8fc07eeea611531507ddb31a08afd05380`. Which operations may
retry, and how long can they occupy a peer's connection?

## Observed in #115

* Both the registered greeting at 0x2ad17db and the recheck at
  0x2ad42b3 call [verify_peer](../RE-012-node115-gossip-verify-peer/README.md)
  at 0x2ae0920. The call at 0x2b6a6a6 writes with the default wait.
  0x2b6a7df loads 0x2710 for Peers. 0x2b6a8dd sets timed-header
  mode. The response reader checks wire length and decoded capacity
  separately. The row reservation at 0x232cdc5 uses 24 bytes per
  entry plus 12 for the tag and count. It admits 416 entries (9,996)
  and rejects 417 (10,020), independent of their compressed size.
* The ten-second RPC wait covers all of its dial attempts, the write,
  and the response. The second stage constructs port 4001 at 0x2ae0b6b.
  It gets a separate five seconds. The poll at 0x2ae0e75 precedes
  timer polling at 0x2ae0e9e and success drops the socket at 0x2ae10c2.
  The [registered sender](../RE-012-node115-receive-select/README.md)
  suspends on a pending check before resuming selection.
* The [missing round caller](../RE-012-node115-i11360-pair-a/README.md)
  builds tag zero and the inclusive range at 0x5a83658..0x5a8366a.
  0x5a83698 calls the [inlined RPC](../RE-012-i3911-gossip-request-inlined/README.md)
  at 0x5a6a640. 0x5a6a6c6 loads 10.0. 0x5a6aa2c stores port 4002,
  0x5a6aac5 loads 2.0 and 0x5a6aacf stores it at +0xa40. The loop
  bound at +0xa70 comes from the all-ones word at 0x5a6ac42.
* After the dial at 0x5a6b1cf, tag two takes the error arm through
  0x5a6b229. 0x5a6b333..0x5a6b34e reads +0x20 from the record
  starting at +0xa20 and enters the sleep poll at 0x5a6b0fd.
  On completion 0x5a6b16b..0x5a6b186 checks the count and increments
  it for the next attempt. A successful dial branches at 0x5a6b223
  toward encoding, the write at 0x5a6b4b8 and read at 0x5a6b78c.
  The pending path reaches the outer timer at 0x5a6b7d1.

## INFERRED implementation

`src/hl-node/src/loopback_sync.rs` drives the existing verification
future with a current-thread Tokio runtime on the registered connection
thread. Both dial stages keep the [listener IP](address.md) and the
loopback guard. The existing async stream receives the actual time,
description and size arguments. This lets a pending socket yield to
the RPC timer. The outer sender still waits for the check. There is
no change to the periodic success flag, quorum test, dial order or
encoded messages.

`src/node-runtime/src/gossip_rpc/query.rs` keeps the smaller of the
bootstrap budget and the ten-second RPC budget. A connection error
waits at most two seconds before another attempt with the remaining
time. A connected socket enters the existing write and read path once.
The caller-supplied dialer must now be reusable (`FnMut`). The
in-tree bound and unbound callers already satisfy that contract.
Blocking scheduling and readiness at the exact deadline can differ
from the captured poll. This does not establish instruction identity,
current release compatibility or a new reconstruction gate.


## Evidence

Change types: non-ui

Proof of change: [Selected disassembly, before and after runs](deadlines.log).
The old serving process closed both a delayed reply and an in-budget
reply with EOF. The test runs the real binary against two loopback
listeners. It sends two bytes of the header, waits 5.5 s, then completes
the frame. Admission now succeeds at 5.590 s. With segments at 0, 4 and 8
seconds and one byte missing, the node closes at 10.004 s without using
4001. A 416-row reply padded to 10,000 bytes succeeds both uncompressed
and as a 1,707-byte compressed body. A 417-row reply, 10,001 wire bytes
and 10,001 decompressed bytes independently fail before the second dial.

Runtime logs: With the original block dialer the refused connection
failed in 114 microseconds. The new dialer retried after two seconds,
with 7.993 seconds left. A 125 ms bootstrap budget expired in the first
sleep. The connected short-read control saw no second request. In a
Linux process test the live peer sends round 2 before port 4002 starts
listening. It receives the single range 1..=1 after 2.068 s from the
expected IP. The saved two-block checkpoint matches the source root.
A second test recovers the same missing round through two reconstructed
processes, including both return connections and a Peers answer.

The public Testnet check received status on Linux at heights 829739861
and 829743234. The fork version agrees with signed metadata for release
1340. On macOS two roots and four referrals accepted TCP. No callbacks
were observed, all six live greetings timed out and the separate latest
round request returned Peer-only. This does not establish why a callback
did not arrive. No public block, snapshot, verified state root or node
identity was obtained. These probes ran only the source builds. The log
omits local paths, substitutes names for public addresses and drops
unrelated nearest-symbol labels in disassembly. Addresses and opcodes
are unchanged.

Test results: Source commit `a340a62194d0c7013f7cc16f49ece50fe7a390d2`.
The Linux runs passed the nine selected admission, catch-up, recovery
and two-node checks. The unchanged idle-stream regression separately
failed on one vCPU at 22.207 s for 20 s, after an earlier two-vCPU
failure at 21.710 s. The failed assertion and both measurements are
retained. On macOS 57 focused node-runtime tests and 41 binary and
process tests passed. The latter include the large EVM snapshot test.
All 47 targeted Python tests passed. The repository-wide suite is
outside this result. `make doctor` and `make verify` passed on the
source base before adding these evidence files.

The Linux build used Rust 1.95.0 with the repository lockfile, the
Zig 0.14.1 C/C++ driver for glibc 2.36, SSSE3, system OpenSSL 3 and
cached source builds of RocksDB, Snappy and jemalloc (with `-fwrapv`).
See the [cross-build notes](state-peers.md). Tests ran under QEMU
11.1.0 on Debian x86-64 with the test binaries and the matching
`CARGO_BIN_EXE_hl-node` path in the same guest. The initial Apple
arm64 build stopped because the vendored cpufeatures 0.3.1 manifest
lacks its target libc dependency. The supplementary Mac build used
the same source via a temporary manifest with the upstream cpufeatures
0.3.1 dependency declaration. No tracked dependency or tool was changed.

To reproduce the projections, use the [verification replay](peers-dial.md)
on the #115 image. The interpreter matched all 942 saved rows and all
27 recorded control outcomes including the four unchanged cases.
These supply scheduler inputs. The disassembly pins the separate
block caller and inlined dial loop. Commands below assume GNU binutils
and a native x86-64 Linux build. The process tests use only loopback.

For the supplementary binary and process run, point Cargo at the
temporary hl-node manifest described above and run the last command.

```sh
image=artifacts/node/115/hl-node
sha256sum "$image"
objdump -d -w -Mintel --start-address=0x5a82670 --stop-address=0x5a836a5 "$image"
objdump -d -w -Mintel --start-address=0x5a6a640 --stop-address=0x5a6bfaa "$image"
python3 -B tools/run_tests.py --only test_gossip_rpc_connections_local_state_115.py \
  test_gossip_rpc_request_115.py test_lu_unfold_state_115.py test_verify_peer_115.py
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test client_blocks_dial --test nv_bootstrap --test verify_peer \
  --test gossip_verification --test gossip_listener_replies --test gossip_rpc \
  --test gossip_disconnect --test gossip_candidates --test gossip_retry_deadline \
  --test connections_and_local_state -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --test observe_gossip --test sync_gossip --test live_stream_processes \
  -- --test-threads=1 --nocapture return_check_ catch_up_ \
  the_reconstructed_listener_admits periodic_checks_publish \
  missing_parent_waits_for admitted_receiver_recovers_round_one \
  two_nodes_follow_each_other a_failed_peer_is_dialed_again_and_then_another_one
cargo test --offline --locked --manifest-path "$HOST_MANIFEST" --bin hl-node \
  --test observe_gossip --test sync_gossip --test nonvalidator_startup --test offline_run \
  -- --include-ignored --test-threads=1 --nocapture
```
