# RE-012-peer-ingress · Deadline on a silent live stream

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Can the listening follower actually yield to the
per-message timer? The [earlier run](address.md) exceeded the upper
bound on a silent socket. With the [return-check fixes](deadlines.md)
alone, the same test on a single vCPU measured 22.207 s for 20 s.

## Observed in #115

The [reader poll](../RE-012-node115-gossip-nv-reader/README.md) at
0x5a806f0 sets up a 10,000,000-byte read and a twenty-second deadline
at 0x5a80918..0x5a8095e. The read at 0x5a80cb9 precedes the timer at
0x5a80cf5. A pending header has no separate timer. A pending body has
its own timer inside that same deadline. The typed decode at 0x5a80de7
precedes publication at 0x5a80ede. The success edge at 0x5a80f30
returns to 0x5a808d8 for a fresh deadline. Replayed the pinned image
against 501 schedules, 12 nested reads and ten controls. The
[dialer replay](../RE-012-i11360-live-stream-dialer/README.md)
reproduced all eleven saved wire frames and both controls.

## INFERRED implementation

In `src/hl-node/src/live_stream.rs`, the existing reader thread now
runs `NvSender::forward_timed` with the async transport's typed reader.
The old thread set the socket read timeout to the time left, then
blocked in the kernel. It had no independent timer to poll during
that call. The replacement gives the timer and frame reader the same
Tokio driver. Frame errors, a closed channel or expiration release the
producer. The dialer retains a shutdown handle only after a successful
greeting. This also avoids retaining a duplicate descriptor across
the failed greeting drop at 0x5a66fb1 and its two-second sleep.
No changes to the transport, decoder, scheduler model, channel,
existing test assertions, timing tolerances, peer filters or public admission rules.

The two earlier packet manifests follow this integration source.
Its previous SHA-256 is
`5201dc966a9eca041430476390e53f34056db2461678c9b7259e96c22cf36b60`
at `a340a62194d0c7013f7cc16f49ece50fe7a390d2`. Both earlier sets of observations,
their failed controls and the captured executable are unchanged.

## Evidence

Change types: non-ui

Proof of change: [Live reader transcript](stream-read.log) records the
old failure and the unchanged process test on the replacement binary.
The check measures time between peer acceptance and EOF, then observes
the next dial. Host scheduling and socket timeouts can both affect
these measurements. No claim about the sole cause of a late wake.

Runtime logs: After the change the same one-vCPU guest passed the idle
and reconnect assertion. On that run the split relay delivered all
three expected block forms and reached height 4 but missed the four
second limit at 7.816 s. The two-vCPU repeat passed split relay and
failed a separate five-second check in the redial sequence at 4.873 s.
Both configurations passed the fatal stream and rejected block check.
These two runs used `a340a62194d0c7013f7cc16f49ece50fe7a390d2`
plus the reader change with the original test source. Timing assertions
were left in place.

Test results: `8a2a630836a2d82397ab8aeb60013ff900de7a98` combines
the reader, the two prior RPC fixes and the updated non-quorum listener
from main. The integration checkout used
`9b9573efbd551493ecb66ae76354cedc9bc740d6` plus the reader and
new test. Compared the changed files and checked the remaining sources
against the tested commit. All 15 focused node-runtime tests passed.
On Linux the three selected sync cases, both loopback admission tests
and two followers exchanging blocks passed. The observer run passed
five of six. The first recheck reached the test before nine seconds
had elapsed since it finished querying the initial peer table. During
test teardown the log writer reported a missing temporary directory.
The integrated two-vCPU run passed all five live-stream process tests
together in 118.43 s. It observed the failed socket close at 3.52 ms
and the next greeting at 2.009 s. This is one passing run, with the
timing variation above still relevant.

A separate run of the same periodic test verified the peer at
10.047 s and removed it at 20.172 s following a malformed response.
All these results, including the earlier failures, are in the log.

The added socket-lifetime control reads a real process greeting,
half-closes the reply direction and waits up to one second for EOF.
The test binary and guest are held fixed. The previous executable
returned no EOF before the read timeout. With the updated executable
the peer observed EOF at 18.353 ms and a fresh greeting at 2.108 s.
The original timing and split-relay tests are unchanged. The previous
process test source has SHA-256
`7797623f169ba1fa50c52d2d78e26b515f312dcf2167fc1dfca9dbe3bef406d8`.

The combined Linux binary received Testnet status at 829771249 and
829771416 and passed a bound startup dry run with signed release 1340
and policy index 16. The statuses remain unauthenticated. The command
did not claim admission or receive any public block. The transcript
replaces build paths and public peer IPs. Loopback addresses are test
data.

The earlier supplementary macOS library run in the build environment
of [deadlines.md](deadlines.md) passed 535 of 536 tests. The inventory
test supplied a 101-byte path for `fileSnapshot` and observed a refusal
in both states instead of null. Repeating that test and eight related
checks on the same test binary with a short temporary directory passed.
The [100-byte bound](../RE-012-i11361-pair23-B-api-dispatch/README.md)
was unchanged. To reproduce the focused rerun use a short `TMPDIR`
and the supplementary host manifest.

```sh
TMPDIR=$(mktemp -d /tmp/hl-115.XXXXXXXX) cargo test --offline --locked \
  --manifest-path "$HOST_MANIFEST" --lib -- --test-threads=1 --nocapture \
  live_stream::tests loopback_sync:: http_server::inventory_tests http_server::refusal_tests
```

The Linux build uses the [same compiler and test environment](deadlines.md).
The static replays interpret the pinned #115 code. Only the source-built
executables ran. No live chain operation, instruction-equivalence
claim or change to the completion gates.

```sh
python3 -B research/work-items/RE-012-node115-gossip-nv-reader/verify.py
python3 -B research/work-items/RE-012-i11360-live-stream-dialer/verify.py --self-test
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test nv_reader --test gossip_candidates -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --test live_stream_processes --test live_stream_exit -- --test-threads=1 --nocapture
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --test observe_gossip --test sync_gossip --test loopback_processes \
  -- --test-threads=1 --nocapture return_check_ catch_up_ \
  the_reconstructed_listener_admits periodic_checks_publish \
  missing_parent_waits_for admitted_receiver_recovers_round_one follow_retries_failed_replay \
  listening_follower_without_stakes gossip_permits_are_held
```
