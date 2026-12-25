# RE-012-peer-ingress · Reopen a signed startup checkpoint

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7d19fb1ce5fd8795da2a28b36feff1a88f70c52`. Components hl-node
and node115-rocksdb-checkpoint.

## Question

Can a startup directory pass the [first batch](join.md) admission
after its database has gone missing or changed? On the base, directory
mode reads the saved vote, state, release and three EVM records. It
does not inspect the saved EVM rows. Reopening a writer can create a
missing shard. Three prefix scans can overlook unsupported keys.

## Target

[Instructions and FDEs](receipt-target.txt) from GNU objdump
`-d -Mintel` at the linked addresses. The [row study](../RE-009-node115-checkpoint-hash-batches/README.md)
traces the constructors at 0x3c27f30, 0x3c284f0 and 0x3c28210 to the
account, contract and storage encoders. Their respective calls into
0x3d9e820 are at 0x3c29184, 0x3c292da and 0x3c2942a. The storage entry
is **0x3c29370**. The 0x3c29390 annotation in the existing Rust adapter
points inside the load starting at 0x3c2938e. No encoder was changed.
The [target join](../RE-012-node115-gossip-joined-digest/README.md)
calls 0x4e46090 at 0x5646bdb and the root entry via 0x64e7820 at
0x5646bf0. Both 16-byte halves must match at 0x5646c7d..0x5646cad.

## Inferred implementation

All changes carry the `INFERRED #115 RE-012-peer-ingress` marker at
the function or module. The strict scan and CLI restart policy are
local choices. The original cache reader, prefix scanners, row
encoders, batch fold, quorum checks and engine remain unchanged.

* `src/node115-db/rocksdb-checkpoint/kv.rs` adds one visitor. Check
  directory types, completion marker and CURRENT before opening
  read-only. The Rust binding can create a directory even on this
  open path. Reject symlinks at the checkpoint, height, shard, marker
  and inside the shard. Propagate iteration errors.
* `src/hl-node/src/observe/bootstrap.rs` applies the same ordering,
  local byte budget and three existing row encoders to received and
  persisted rows. Scan after Done and compaction before publishing.
  Fold into three LtHash records directly, without retaining three
  vectors of rows. Fail on an unsupported row, including a key outside
  the three prefixes. Keep the local 256 MiB charged limit.
* `abci_state_file.rs` and `loopback_sync/ingress/named.rs` retain
  the exact three records from a successful paired-root comparison.
  `observe/bootstrap/receipt.rs` compares them with a fresh scan at
  the admitted height before allowing directory mode to proceed.
  There is no second sidecar read. The explicit file mode still
  requires operator trust. Keep the startup directory private, under
  trusted parents and free of concurrent writers. This checks visible
  logical records, excluding obsolete physical versions and bytes
  outside the existing semantic encodings.

## Evidence

Change types: non-ui

Proof of change: A synthetic post-quorum fixture reopens twice with all
names, file bytes and modification times unchanged. A different height,
a missing or linked marker, CURRENT or shard, an extra symlink, and a
changed account with a replacement sidecar all fail. With all three
lanes populated the scan agrees with the existing batch implementation.
Adding an Ex key leaves that earlier result unchanged and fails the new
check. The admitted timeout test in `src/hl-node/tests/verify_gossip.rs`
replaces the sidecar and confirms that the first verifier retains the
original records. These tests inject synthetic votes only in test code.
Production continues to reject empty lists.

Runtime logs: [macOS checks](receipt-checks.log) include 180 application
and 16 Python checks. [Linux guest](receipt-linux.log) includes 32
passing checks, two public Testnet status responses, the expected stale
checkpoint rejection and a second boot with no external interface for
the local block tests. The Linux executable has SHA-256
`319c5b7c7cdc8ff89717fb537649be6ea82b407d04a7cae2da6772eaacc9ae03`.
The version output uses the reconstructed target's metadata. The
executable hash identifies this source build. Only the status requests
in that guest went to public peers. See [release checks](release.md)
for the signed metadata and stale fixture. Peers are pseudonymized,
local build paths shortened and repeated freeze warnings elided.

Reproduction uses the compiler and QEMU setup in [integrated.md](integrated.md),
with the pinned release files as in [release.md](release.md).

```sh
cargo test --offline --locked -j 3 --manifest-path src/hl-node/Cargo.toml --bin hl-node --test ledger_restart --test evm_l1_effects_115 --test native_rocksdb_store --test bootstrap_gossip --test gossip_override --test offline_run --test checkpoint_extended_cross_format_115 --test checkpoint_root --test abci_state_file --test checkpoint_state_file_inputs --test client_blocks_qc_sync --test gossip_execution --test native_gossip_checkpoint --test gossip_checkpoint --test nonvalidator_startup --test cli_and_workspace --test verify_gossip --test observe_gossip --test sync_gossip --test sync_metadata --test checkpoint_evm_rocksdb_root_115 --no-fail-fast -- --nocapture --test-threads=1
python3 -B -m unittest -v tests.test_hl_node_workspace_115 tests.test_i3929_hl_node_integrated_executable_115 tests.test_i3929_hl_node_sync_and_validation_115 tests.test_node_runtime_hl_node_arguments_115
cargo test --no-run -j 6 --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml --bin hl-node --test verify_gossip --test sync_metadata --test bootstrap_gossip --test sync_gossip --test observe_gossip
```

No captured program ran. No authenticated public snapshot, public
block sync, engine execution of this receipt, byte comparison,
normalization masks or milestone credit.
