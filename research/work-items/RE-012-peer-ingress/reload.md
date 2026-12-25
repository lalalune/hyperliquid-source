# RE-012-peer-ingress · Replace a follower's roots between live sessions

Component `hl-node` on `c4b272603ce20fb4df8f8ee3a7bd483ffbd7e9a7`.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Change type is non-UI. The question is when a running follower should
use a new root and broadcast group from its startup override.

## Target observations

[Focused FDEs, relocations and instruction windows](reload-target.txt)
use the linked ELF addresses, with no masks or target execution.
At 0x5a826eb and 0x5a85126 the zero arm goes to 0x5a84ac8. The call
at 0x5a84ae9 reaches 0x57d2f80 before copying the next search list.
In contrast, the retry jump at 0x5a86a77 goes to 0x5a85306.
I grouped the [worker schedules](../RE-012-node115-gossip-nv-worker/decisions.tsv)
by source and event counts. Each of the 394 file-backed snapshots has
a preceding reload event. None of the 394 fixed snapshots does. No
snapshot intervenes between any of the 756 retry events and the next
attempt across 404 schedules. These are stored comparison inputs and
observations from the [worker study](../RE-012-node115-gossip-nv-worker/README.md).

The indirect slot 0x64e0008 resolves to 0x154ce40. The sample update
at 0x154cfbe precedes the metadata call at 0x57d2fd0. A newer stamp
reaches the decoder at 0x57d304d before the timestamp stores beginning
at 0x57d317f. See the [clock comparison](../RE-012-node115-gossip-override-cadence/README.md)
and [file study](../RE-012-node115-gossip-file-reload/README.md) for
the strict five-second gate, second-resolution file time and parse errors.

## Inferred integration

The [command](../../../src/hl-node/src/observe.rs) previously discarded
the tracker after copying its startup value. Both follow commands now
poll the existing tracker on the first search and after the receiver
disconnects and waits 100 ms. A greeting refusal stays within the same
search, even after its five-second delay. A file change cannot interrupt
an active stream. A file absent at startup is never added to a fixed
configuration. A missing file or failed parse keeps the last snapshot.

The command stops on a decoded wrong chain, invalid or empty roots or
an expansion from loopback-only roots to remote roots. Discovery needs
both the launch flag and the current file setting. The referral budget
and queried set persist. Checkpoint commands with only loopback roots
reject discovery because those fixtures can skip public release checks.
These are local policies. The recovered tracker itself accepts decoded
chain changes and empty lists. No production runtime, verifier, wire
codec, consensus implementation or matched byte window changed.

## Validation

The [negative control](reload-negative.log) ran the new sync test with
the previous macOS executable. It saved height 1 but repeated the
default greeting instead of requesting split blocks. The [new test](../../../src/hl-node/tests/sync_gossip.rs)
changes the file while the old session remains connected. It checks
the first commit on that session, the new greeting, and the next commit
against an independently advanced local engine and the persisted tip.
macOS uses one loopback IP. Linux uses separate IPs. The [Linux observer
test](../../../src/hl-node/tests/observe_gossip.rs) refuses the first
greeting and checks the old list on retry, the new list after a successful
connection closes, and an empty RPC listener queue without opt-in.

```sh
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test sync_gossip --test observe_gossip -- --test-threads=1
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test nv_bootstrap --test gossip_live_reload -- --test-threads=1
```

[Host checks](reload-checks.log) and [Linux x86-64 checks](reload-linux.log)
include source and executable hashes. The first host startup test on
case-sensitive HFS+ read back a whole second before the epoch for a
timestamp one nanosecond before it. It failed in the fixture before
calling the tracker. The [original failure](reload-negative.log) is
retained. Repeating the same tests on APFS and Linux preserved the
timestamp without changing the assertion. Linux used a source build with
SSSE3 in QEMU. Only the status guest had external networking. A stale
synthetic checkpoint passed offline admission and failed the live age
check. Logs substitute local paths, public root addresses and ephemeral
localhost ports, trim whitespace and collapse repeated synthetic freeze
warnings. The signed release check covers the fork version. The public
heights and rounds remain unauthenticated. No public block reception,
network state root agreement, full-suite pass, byte equivalence or
completion credit is claimed.
