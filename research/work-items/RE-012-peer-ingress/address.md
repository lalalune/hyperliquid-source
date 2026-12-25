# RE-012-peer-ingress · Address used for block recovery

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. The [address transcript](address.log) binds the source,
before and after executables and Linux process tests to base
`9060087838183e22c94be0a851076a01c58796e9`. The intervening merge through
`1ba73ec2c4609fb40efeac265fe2a21c36541dba` left both changed files alone.

## Observations

The [RPC dispatch](../RE-012-node115-gossip-rpc-dispatch/README.md) at
0x5a61539 calls 0x5a5dbc0 through 0x64ebfb0. The handler passes the
client's four bytes to the child table at 0x5a5dc0e, preserves them in
r12d and ORs the result with equality to 0x0100007f at 0x5a5dc16.
This is exactly 127.0.0.1. The other arm at 0x5a5dc9c checks private
address ranges before the rejection through 0x5a5de83. A second address
in 127/8 needs an actual entry. The membership check is independent of
the [periodic verification bit](periodic.md).

## INFERRED implementation

A listening follower with validator stakes already binds the 4001
stream, discovery and missing-parent queries to its listening IP.
The separate catch-up path opened new sockets with no bind. In the
Linux guest all three requests used 127.0.0.1, so a server without
any corresponding peer entry returned a block.

In `src/hl-node/src/loopback_sync.rs` carry the listening IP through
status on 4002, the local state claim on 3999, and each ClientBlocks
page on 4002. Include fallback probes before the stream is established.
A bind failure ends that attempt. Standalone fetches and non-listening
followers have no configured address and keep their previous behavior.
The local 3999 claim, listener identity and scheduling are integration
choices. No claim of matching socket setup in the target. No codec,
admission, localhost exception, signature or root check was changed.

## Evidence

Change types: non-ui

Proof of change: The two Linux controls in
`src/hl-node/tests/observe_gossip.rs` failed against the old executable.
The same inputs now give a Peer-only rejection with height still zero
before admission. The other test isolates the live peer from the fallback
list, records the dialer's address on every port, forwards requests to a
fixture for encoding and reopens the checkpoint at round one. The
separate two-node test exercises the reconstructed listener directly.

Test results: 548 host tests passed. In the x86-64 guest 15 of 16
selected process tests passed, including corruption, a checkpoint
of 210 blocks, two listening peers and multi-peer failover. The
unchanged live-stream timing test measured 21.710003 seconds for the
20-second idle close, outside its upper limit of 21 seconds. The
failure is retained in the transcript. No full-suite or completion claim.

Runtime logs: [Commands and selected outputs](address.log). Public
addresses and local build paths were normalized. Only the source-built
node ran. Signed Testnet release 1340 agreed with hardfork 1634 in
two read-only responses. No public admission or block was observed.

## Reproduction

Use [the Linux environment](startup.md) with the allocator settings in
[state-peers](state-peers.md), Rust 1.95.0, Zig 0.14.1 and
`CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`. No captured execution.

```sh
p=research/work-items/RE-012-i11360-loopback-gossip-admission
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
for entry in 5a60a50 5a5dbc0 4fac7e0; do
  stop=$(awk -v f="0x$entry" '$1==f{print $2}' work/index/node-115-fde.tsv)
  gobjdump -d -w -Mintel --start-address=0x$entry --stop-address="$stop" artifacts/node/115/hl-node
done
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib --bin hl-node --test observe_gossip --test sync_gossip --test nonvalidator_startup --test offline_run \
  -- --include-ignored --test-threads=1 --nocapture
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --no-run --target x86_64-unknown-linux-gnu \
  --test observe_gossip --test live_stream_processes --test client_records_processes --test live_stream_exit \
  --test i11360_slice2_compat --test sync_gossip
```

In the guest run each test with `--test-threads=1 --nocapture`.
Filter observe_gossip with `catch_up_ the_reconstructed_listener_admits periodic_checks_publish`,
i11360_slice2_compat with `dialer_handles_all` and sync_gossip with
`admitted_receiver_recovers_round_one`. The negative run used just
`catch_up_` and the test patch against the original implementation.
The two public reads used `--chain Testnet run-non-validator --observe-gossip status --gossip-release 1340`
with networking authorized. The bootstrap command used
`--bootstrap-gossip snapshot --gossip-bind 0.0.0.0 --gossip-release 1340 --verify-batches 2 --dry-run`.
