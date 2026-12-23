# RE-012 #3911 historical channel source identity

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Verification at 75ac873a2a21 failed after 7444817c86 combined the
new send_status path and the synchronous receive work. Three channel
packets pinned a different channel.rs. Their manifests originally
identified the sender in 3fa6a13596 together with the later receiver.
Joining the prefix from 3fa6a13596 up to `impl<T> Receiver<T>` and the
receiver from 75ac873a2a21 from that boundary reproduces the full
553ed5bd53ff40185d0e4e91bdd42fa242db8265c119a339e37d2b4e3f1e4b30 hash
that all three require. The archived MIT source here is evidence only.

Each original manifest is preserved. The reference to that one file
now resolves to its historical contents. The live sender in
`src/net-utils/src/channel.rs` instead delegates to send_status, with
track_caller and an explicit result. Its digest at inspection was
423527c417ffa59f2ce8b42610a61d3f721bd37ef3d6b5ec306aaf030af3c608.
We retain all original comparisons as historical and make no new claim
that the revised sender produces the same compiled body.

```sh
python3 -B research/work-items/RE-012-i3911-channel-send-history/replay.py
python3 -B tools/run_tests.py tests --only test_node115_channel_repoll_terminal.py test_node115_timestamped_channel_forwarding.py test_transport_b_blocking_recv_115.py test_transport_b_forward_115.py
```

All four focused test files passed. The replay checks the entire
historical file, both unchanged source intervals and the exact manifest
diffs. It rejects the changed sender, truncation and a substituted receive
method. The original standalone channel build on this box stopped before
compilation because its locked Tokio 1.52.3 requires a missing offline
mio package. No live dependency was substituted for that historical build.

## Manifest check after later rebuilds (2026-12-19)

The replay first required each packet manifest to equal its preserved
original with only the channel line substituted. That froze every other
digest, so no packet could record a rebuild. It now requires that the
original channel entry is absent, that the historical entry appears
exactly once, and that every path the original manifest pinned is still
pinned. The blocking-recv packet now compiles this historical file from a
byte-identical copy and adds that copy to its manifest. The
[checks](checks.txt) hold the new replay output.
