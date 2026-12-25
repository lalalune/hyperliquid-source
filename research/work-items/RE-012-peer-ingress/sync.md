# RE-012-peer-ingress — from a live Client to a saved checkpoint

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components `node-runtime`, `transport`, consensus and the existing local engine.
Source base `99ce8859abe6b7b220dc12adc40cf85d1ac8acaf`.

## Question and scope

Can the non-validator recover missing parent rounds and save only a
proof-terminated batch, using its own trusted state across restarts?
The earlier observer has no engine. The prior follower was reachable
through a loopback-only flow with a separate local state-root claim.
A live 4001 stream does not supply that claim. The new entry point uses
the existing NV receiver and the existing detached checkpoint writer.
It makes no claim of network state-root agreement.

## Target observations

[Instructions and FDE records](sync-target.txt) come from the pinned
ELF. There are no normalization masks. The following observations
constrain the implementation. The scope of each cited packet still applies.

* The [startup caller](../RE-001-i11358-w21-startup-metadata-gate/)
  loads state +0x18 at `0x2af07b2`. The checker calls `0x50d9c50` at
  `0x595b0e7`. Its successful decode compares the 64-bit value at
  result +0x30 with that state word at `0x595b108`. Snapshot ordering
  alone cannot implement this equality.
* The [content reader](../RE-001-i11358-w11n11-metadata-content-gate/)
  calls `0x57c3920` at `0x50d9f55`. The checked-in release 115 document
  authenticates under the Mainnet signer sets with `hv=109`. The Testnet
  check rejects it. The signed `bh` remains an opaque field here. We make
  no claim that it equals an ELF hash or a network state root.
* The [Context visitor](../RE-017-node115-checkpoint-hardfork-pair/)
  projects version and round to +0x18 and +0x20. [NV execution
  initialization](../RE-012-node115-gossip-execution-startup/) loads
  those words at `0x2cbfd2e` and `0x2cbfd2a`. The engine's previous
  offline constant 1 could neither admit nor preserve fork 109.
* [Session](../RE-012-node115-gossip-nv-session/),
  [bootstrap](../RE-012-node115-gossip-nv-bootstrap/) and
  [delivery](../RE-012-node115-gossip-nv-delivery/) track the hardfork
  pair, split transaction owners, predecessor and pending proofs.
  Both the gap and live paths call `0x5a897e0` at `0x5a82d3c` and
  `0x5a8438a`. The existing range planner requests at most 100 rounds
  per inclusive page and refuses a difference above 30,000.

## Inferred implementation and effects

All new integration code is marked `INFERRED #115 RE-012-peer-ingress`
by module or at the changed path. There is no matching-window, helper,
relocation, vtable or whole-binary credit.

* `src/hl-node/src/main.rs`, `cli.rs`, `observe.rs` and `observe/sync.rs`
  give the non-validator an explicit `--sync-gossip` mode. See the
  [operator instructions](../../../src/hl-node/README.md). The root
  snapshot is fixed. The live socket and its missing-parent requests use
  the same peer and optional source bind. No peers learned on the wire,
  API service, transactions sent, chain actions or validator mode.
* `src/node-runtime/src/artifact/signed.rs` and `signed/envelope.rs`
  share the existing ordered payload verifier and both signer checks.
  Requiring release 115, selecting the metadata file under the data
  directory and allowing an absent file only for loopback fixtures
  are local policy. The signed file does not authenticate the checkpoint.
* `src/hl-node/src/engine.rs`, `nv_state.rs` and `offline.rs` preserve
  the admitted fork through restore, detached replay, NV initialization,
  save and inspection. Offline opens retain their original ceiling.
  The data-directory writer lock excludes competing node processes.
  The sync sidecar position must match the decoded checkpoint.
* `loopback_sync.rs` exposes `loopback_sync/ingress.rs` for the checked
  handoff. No public loopback server was enabled. Peer status cannot
  supply the chain, fork, signer set or trusted predecessor. Only an
  existing trusted local checkpoint with usable staking history is
  eligible. At the initial boundary the expected predecessor is zero.
  On a later round the first block must extend the saved digest.
  The synchronous adapter refuses a stalled history and never lowers
  quorum. A valid batch is rechecked by the engine, replayed separately,
  persisted with normal retention and adopted before JSON output.
  Read failure in follow mode drops unconfirmed rows and the split cache.
  Admission, persistence and verification failures stop the command.
* Five existing i3929 manifests track the live `main.rs`. The i11360
  client-record manifest tracks the live `nv_state.rs`. Only those
  file hashes changed. The reference packets, controls and their
  negative results remain unchanged.

## Verification

Reproduce the focused instruction selection with GNU objdump after
`make index fde-index`. The unmodified captured node is only read as data.

```sh
{ shasum -a 256 artifacts/node/115/{hl-node,node_metadata.json}; objdump --version | head -1; head -1 work/index/node-115-fde.tsv; for addr in 2af0660 595aff0 50d9c50 2cbfd10 5a82670 5a897e0; do
row=$(grep "^0x${addr}[[:space:]]" work/index/node-115-fde.tsv)
echo "$row"
objdump -d -w -M intel --start-address=0x${addr} --stop-address=$(echo "$row" | cut -f2) artifacts/node/115/hl-node | grep -E '^[[:space:]]+(2af07aa|2af07b2|2af07ba|2af07c0|2af07c3|595b05d|595b060|595b0f[0-9a-f]|595b10[0-9a-f]|595b146|2cbff63|2cbff8b|2cbffa5|2cbffb2|2cbffd1|5a8729[0-9a-f]|5a876[456][0-9a-f]|5a82d3c|5a897e0|5a83ca1|5a88d17):|call[[:space:]]+(50d9c50|57c3920|5a897e0)|^[[:space:]]+2cbf.*\+0x(18|20)\]'
done; } > work/sync-target.txt
diff -u research/work-items/RE-012-peer-ingress/sync-target.txt work/sync-target.txt
python3 -B research/work-items/RE-017-node115-checkpoint-hardfork-pair/verify.py
python3 -B research/work-items/RE-001-i11358-w21-startup-metadata-gate/replay.py
python3 -B research/work-items/RE-012-i11360-client-records-between-processes/verify.py --self-test
```

The [offline checks](sync-checks.log) include the source hashes, build
commands and selected output. `tests/sync_metadata.rs` uses the actual
signed metadata with synthetic local state and test signers. Its
Mainnet-labelled output is entirely local. `tests/sync_gossip.rs` uses
the existing Testnet fixtures. The tests have no public destinations.

## Evidence

Change type is non-UI. Source revision
`b16b004966569302b4e36bfee413bbc44be55f57`. The Linux amd64 build
used Rust 1.95.0 under emulation with Cargo locked and offline. The
initial build began before the metadata change and used a stale library.
The rebuilt source files were hashed in both environments. The standalone
build produced the same file digest as the tested CLI.

* On Linux, the source peer performed the 4002 and 4001 callbacks,
  accepted the greeting and pushed only round 2. The receiver retrieved
  round 1 by RPC and persisted both with the same local root as the
  sender. Reconnect after an unconfirmed branch, explicit and split
  attachments, lost proof, corrupt signature, changed payload, cleared
  votes, wrong fork, wrong range, unrelated valid parent, a competing
  writer and recovery after process exit are exercised in the tests.
  The signed metadata test separately distinguishes heights 1 and 2
  from rounds 51 and 52. Both survive the read-only restart check.
* The Linux selections passed 61 application and 45 runtime cases.
  A concurrent run measured 4.87035146 seconds in an existing 5-second
  retry test with a 4.95-second lower bound. The failure is retained.
  The complete selection passed unchanged when run alone. macOS passed
  156 application and 45 runtime tests. The final metadata fixture was
  rerun separately and replaces the three earlier cases in the count.
  All 16 selected Python tests passed. The repository-wide ABCI failures
  in [the original run](README.md) are outside these checks.
* The [public sample](sync-live.log) records only status messages. The
  first watcher received 79 replies, then the new executable received
  626 in the sampled interval. Both heights and rounds advanced. Two
  read timeouts in the latter interval did not stop the watcher.
  Testnet advertised version 1634. No live public block was accepted.

The local checkpoint format, transaction projection and resulting ABCI
root remain reconstruction-specific. A native checkpoint needs its own
typed state and external records. A live compatible peer and independent
root comparison are still required for a public synchronization claim.
