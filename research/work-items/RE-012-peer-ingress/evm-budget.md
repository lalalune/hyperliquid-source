# RE-012-peer-ingress · Receiving a paged EVM snapshot

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Initial base `71c9799195f4871d8bb7f3a024023fdeab25d9e6`.
How much state can the non-validator receive, and how long can it wait for
an individual page after admitting the signed greeting?

## Target observations

[Selected disassembly](evm-budget-target.txt) starts decoding at the FDE
entries. The excerpts retain instruction bytes and select by instruction
start address. No captured execution and no normalization.

* The [EVM receiver](../RE-012-node115-gossip-evm-receive/README.md)
  sets DL to 1 at `0x2ad93e5` and ECX to 4,000,000 at `0x2ad93e7`.
  The stores at `0x2ad9416` and `0x2ad942a` place these at offsets
  8 and 0x20 of the reader at +0x6f0. The call at `0x2ad9452`
  enters `0x2b788e0`.
* The [stream reader](../RE-012-node115-tcp-stream-polls/README.md)
  tests +8 at `0x2b78941`. The nonzero arm loads binary64 40.0 at
  `0x2b78970`. The chunk size at `0x2b799fc` is 4,000,000, so the
  EVM caller's permitted payload fits one chunk. The body timer
  operand at `0x2b79a72` is binary64 20.0.
* The saturating adds at `0x2adb007..0x2adb03e` charge key length,
  32 bytes and value length. The branch at `0x2adb117..0x2adb121`
  allows `(total >> 11) <= 48_828_124` on the path to submission
  at `0x2adbd48`. The maximum accepted total is 99,999,999,999.
  This is a cumulative charge across the snapshot. It differs from
  both the per-frame decoder budget and the sender's page size.

## Inferred integration

The touched CLI branches and observer files are marked
`INFERRED #115 RE-012-peer-ingress`. The CLI and local disk policy are
reconstruction choices. No edits to the runtime receiver, consensus,
frame decoder, RocksDB implementation or matched windows.

* In `src/hl-node/src/cli.rs` and `src/hl-node/src/observe.rs`,
  [the startup command](../../../src/hl-node/README.md#requesting-a-startup-checkpoint)
  accepts an explicit byte budget from the operator. It defaults to
  268,435,456 and rejects zero, overflow, values above the target,
  missing or repeated options and unrelated commands.
* `src/hl-node/src/observe/bootstrap.rs` caps each new transfer before
  page submission. After publication or restart, the row walk uses the
  target maximum. The saved receipt cannot grant extra budget or
  substitute for checking the database. Each row still has to decode,
  sort strictly after its predecessor and participate in the paired root.
  Charges do not predict free space or RocksDB compaction overhead.
* The synchronous adapter reads the five header bytes under one absolute
  40-second deadline and feeds that prefix into the existing decoder.
  The socket then has a fresh 20-second deadline for the remaining body.
  Neither timer can extend the local 600-second transfer budget. The
  greeting remains memory-resident and limited to 256 MiB. Timer polling,
  CPU work, disk latency and simultaneous readiness can differ from #115.

## Proof of change

[Before](evm-budget-negative.log), valid ordered contract pages failed at
the fixed disk budget. Before the separate timers, partial header, partial
body and complete frames all left a 60-second socket timeout. With a
three-second outer deadline the old and new paths both used three seconds.

* `src/hl-node/tests/bootstrap_gossip.rs` exercises the options with
  separate processes. The handoff test retains the old default.
  Unit tests read back the kernel socket timeouts after short and
  complete frames. The final Linux measurements are 40, 20, 20 and 3.
* The 55-byte row test rejects 54 before fetching Done, removes staging
  and publishes at exactly 55. Boundary tests seed counters at the default
  and native ceilings, one byte over each and near u64 overflow.
* The explicit large test submits 135 synthetic Ec pages, ends with Done,
  compacts RocksDB, publishes, reopens the shard and checks all three
  hashes. Expected contract inputs are constructed directly from the
  key suffix and original code. Total charge is 268,659,585 bytes.
  This test supplies decoded pages and a test-only startup quorum result.
  It does not exercise a live signer, full production database or
  100 GB transfer. Socket tests cover separate framing cases.

## Reproduction

```sh
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --bin hl-node --test bootstrap_gossip --test observe_gossip \
  --test sync_gossip --test verify_gossip --test cli_and_workspace \
  -- --include-ignored --nocapture --test-threads=1
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml \
  --test evm_snapshot_receive --test gossip_listener_replies --test gossip_retry_deadline
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml \
  --features async-tcp --test frame_reader_replay_115 --test tcp_typed \
  --test tcp_polls --test tcp_connection --test tcp_admission --test tcp_receive_traffic
```

The large test is opt-in due to storage cost. Use a private temporary
directory with room for the database and compaction. For the decoder
comparison use the [receiver driver](../RE-012-node115-gossip-evm-receive/compare.rs)
and its sibling `verify.py`. The two node_runtime rlibs here came from
the test-profile Cargo JSON outputs of `evm_snapshot_receive` and
`bootstrap_gossip` respectively. The separate driver builds used
`-Copt-level=0` and `-Copt-level=3`. Both matched all 2,366 status and
byte-charge vectors. The checker also reproduced the target records and
case file. No release-profile equivalence follows.

## Run records and scope

* [macOS](evm-budget-checks.log) on
  `4d9894d6c70d7259b595da1adc4c5da0656d650d` plus this change passed
  229 application, 71 runtime and 43 async transport tests, and 16
  Python checks. A separate repeat after fast-forwarding to
  `70e5f55510147c7d937a69bbd15c0b3b7eb63244` passed 44 focused tests.
  Only the first run includes the storage-intensive test. On
  `19055b77ad0ae3516867efa6f54283f1f7b465f5` plus this patch,
  all 474 `hl-node` library tests also passed. Rechecking the four
  ABCI modules with prior suite failures passed all 14 tests using
  GNU objdump and adding `--target=x86_64-unknown-linux-gnu` only to
  the Wave 1 serializer object build. The whole repository test
  suite remains unverified.
* [Linux x86-64](evm-budget-linux.log) used QEMU TCG. On the same
  `4d9894d6c7` source the startup, socket and process tests passed
  (13 unit and 5 process tests). The opt-in large database run was
  separate. The guest read public Testnet status at 827562412 and
  827563470, authenticated release 1340 and signer policy 16, and
  rejected a stale synthetic checkpoint. The maximum budget was
  selected for dry run only.
* The earlier budget build at `71c9799195` plus this change before the
  timer split was exercised offline. A first staging attempt carried
  stale test binaries and is excluded. The replacement guest used
  files linked directly to Cargo's reported outputs and recorded each
  executable hash on boot. It passed 41 ordinary tests and, separately,
  the 135-page RocksDB test in 701.01 seconds. Every field of the
  reopened receipt matched the macOS result, including the paired
  root and linked hash. All nine staged file hashes across the two
  recorded guests matched the corresponding in-guest hashes.
* Logs shorten build paths, substitute names for public root IPs and
  ephemeral loopback ports, trim whitespace and collapse repeated
  synthetic freeze warnings. A status height is untrusted. This does
  not establish Testnet checkpoint admission, public block delivery,
  execution, binary equality or a progress milestone.
