# RE-012-peer-ingress · Dial failures during live discovery

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5f0b049ebe02364688bf3130fdd1b1ab2e869513`. Component hl-node.
Does the live worker give up on a root after one failed Peers dial?

## Observation and INFERRED integration

The [live selection branch](../RE-012-node115-gossip-outbound-candidates/README.md)
calls 0x5a6a640 at 0x5a85a2c. Rechecked [the call, constants and control
flow](live-peers-dial.log) against the authenticated image. This is the
[same RPC path](deadlines.md) as the missing-round call. The constant at
0x5a6a6c6 is 10.0 and the port at 0x5a6aa2c is 4002. The 2.0 at
0x5a6aac5 goes to +0xa40. After a failed dial the code at 0x5a6b33a
reads +0x20 off the record at +0xa20. 0x5a6b34e jumps back to the
wait. The attempt counter advances at 0x5a6b16b..0x5a6b18d.
On success 0x5a6b223 branches past this path before the write and read.

The source-built live follower previously passed a ten-second timeout
to a single dial. In `src/hl-node/src/live_stream.rs` a refused dial now
waits up to two seconds and tries again with the remaining time. The
first connected socket goes through the original Peers exchange once.
The request, read and all waits share one deadline. The local guard
against non-loopback destinations still fails immediately. The separate
public observer already [retried Peers](peers-dial.md). This change
does not enable public relay, bypass peer checks or modify a codec.

The adapter uses blocking sleeps on its existing worker thread.
Scheduling and races at the deadline may differ from the target.
This is inferred behavior. No byte identity or milestone is claimed.

## Evidence

Change types: non-ui

Proof of change: [Linux run and static checks](live-peers-dial.log).
An injected refusal followed by a real loopback socket showed two dials
and exactly one request. Closing after the six request bytes returned an
error without a third dial. With a 125 ms budget only one attempt fit.
All four live discovery unit tests passed, including the complete reply,
trickling reply and loopback guard. Guest durations are virtual time.

The two existing packets that pin the entire source file now refer to
its updated SHA-256. Its previous digest was
`21e50dc0ffcbda773c32537835a5ed6cbd6f02829bff3fa2ba6cd12ebee4e219`.
The worker-exit replay passed 35 cases and 11 controls. The dialer replay
reproduced all 11 wire rows and both controls. Their records and original
negative evidence are unchanged.

Runtime logs: The observer retry test that timed out in the first
[handoff run](live-referrals.md) passed on the exact same test executable
with one virtual CPU and QEMU TCG `-icount shift=0,sleep=off`.
No fixture or deadline edits. Segments below use the [cross-build
settings](state-peers.md), Rust 1.95.0 and a Debian x86-64 kernel.
Only rebuilt Rust ran. Test peers, state and votes are synthetic.

```sh
python3 -B research/work-items/RE-012-i11360-apply-worker-exit/verify.py
python3 -B research/work-items/RE-012-i11360-live-stream-dialer/verify.py --self-test
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib live_stream::tests:: -- --test-threads=1 --nocapture
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node observe:: -- --test-threads=1 --nocapture \
  --skip streamed_pages_can_cross --skip large_evm_snapshot
```

## Combined run

In the same instruction-clock guest, 16 selected observer tests passed
including the new cached and fresh referral scenarios. Two larger tests
were filtered out. Both selected Testnet-mode sync tests passed. The
reconstructed listener checked both ports and served the missing parent
on the admitted connection's IP. The receiver verified the signed batch
and reopened a persisted checkpoint at round and height 2. The separate
late-RPC fixture saw one parent request after 2.006 guest seconds.
The two tests reached the same local root. Neither establishes public
network agreement.

The earlier wall-clock guest passed 11 of 13 verify_gossip tests. Two
fixtures timed out at the 15-second accept loop in tests/verify_gossip.rs.
Both passed on the combined build with the instruction clock, with no
test source or deadline changes. The certificate case checks bad votes,
insufficient quorum, zero and mismatched anchors. The replay case checks
a two-batch projected root, a stale root and a damaged second signature.
The log preserves the first failures and the distinct build identities.

## Refusal followed by another root

The original process test had an RPC listener at the first address but
only a stream listener at the referred address. With dial retry enabled
it reported 15.007466523 seconds against the old expectation of five.
The [process transcript](live-peers-process.log) preserves that failure.
The five-second wait is independently visible at 0x5a86a00. The load
reads 0x4593d0, whose little-endian bytes encode 5.0. The branch at
0x5a86a77 returns to the shuffle.

The two cases now exercise separate paths. An immediate empty reply on
4002 keeps the original five-second assertion and checks that the node
did send Peers. A second case holds 4002 bound without listening, then
checks for ten seconds in the RPC plus five before the next greeting.
Both use the original 50 ms early and one-second late tolerances.
The live worker and executable are unchanged between these runs.
The old `tests/live_stream_processes.rs` digest was
`72efc9c8044b9495b0800f5823ae2b1fce8a0996c455395a2053c040880d99e0`.
Rechecked the dialer wire rows and both controls after the fixture change.

```sh
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test live_stream_processes -- --test-threads=1 --nocapture
```

The first build's two-vCPU guest passed all 15 observer process cases,
including the 416-entry callback boundary. Seven of eight sync processes
passed. The reconnect case hit a broken pipe writing the first block
after a greeting. On the combined build it passed with the instruction
clock. The test builds the signed row between accepting the socket and
replying to the greeting. The wall-clock result alone cannot distinguish
scheduling delay from an early disconnect.

The following 36 focused Python checks also passed.

```sh
python3 -B -m unittest -v tests.test_hl_node_workspace_115 \
  tests.test_i3929_hl_node_integrated_executable_115 tests.test_gossip_rpc_request_115 \
  tests.test_gossip_response_record tests.test_nonvalidator_catchup_115
```

The superseded wall-clock guest also missed the four-second greeting
retry assertion at 19.841477 seconds on the earlier executable. Stopped
that guest during the next case. The instruction-clock suite retains the
two- and four-second redial checks. These are guest-clock checks, not a
measurement of host or public network latency.

The six final process tests passed. The empty response took 5.007251
guest seconds to the next root and the unreachable port took 15.007356.
Four focused synchronization cases passed together, including reconnect
from the durable tip, failure after a saved page, rejecting a fork
mismatch and reopening the saved digest after missing-parent recovery.
