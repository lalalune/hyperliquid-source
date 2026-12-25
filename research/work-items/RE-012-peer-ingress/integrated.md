# RE-012-peer-ingress — checkpoint sync with the restored hardfork

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node / node-runtime. Integration inputs
`7a12425f618f0df2fd1ae0a9c6a25440963450a2` and
`6369b26e5eb425c0f3897565628ed9082cc14bdf`.

## Question and target

Can the [checkpoint follower](sync.md) retain its digest, position and
signed version checks with the newly reconstructed hardfork state and
three native shards? Treat the previous integration as historical evidence.
The [first batch path](join.md) remains read-only and separate.

The [#115 version checker](../RE-012-i3927-hardfork-version-check/README.md)
takes the word at +0x18 in both startup futures. At `0x595b0fa` the
version must equal the release version. The release server's ordering
guard in `0x15a20a0` cannot substitute for that comparison. I reran
the offline interpreter on the pinned ELF. It reports 133 cases with
110 refusals and rejects changes to the version source, equality and
both success paths. [Results and file hashes](integrated-checks.log).

## Which code owns the state

* The integration preserves `src/hl-node/src/engine.rs`, `nv_state.rs`
  and `src/node-runtime/src/artifact/signed.rs` byte-for-byte as source
  files from `6369b26e5e`. This is a source comparison against main.
  There is no machine-code equivalence claim. The engine now derives
  its version from persisted freeze history and includes it in the
  state root. The previous local fork override has been removed.
* Inferred code is marked `INFERRED #115 RE-012-peer-ingress` by
  module or changed path. `loopback_sync/ingress.rs` verifies release
  equality against the restored state, checks the redundant metadata
  position, handles interrupted replacement and repeats inspection
  under the writer lock. It checks height, round, fork pair and root
  after the ordinary writer opens. The original engine owns restoration
  and reconciliation of EVM, Exchange and RPC. The first block of a
  fork can have a zero predecessor at its initial height and round.
  An existing later checkpoint still needs its verified client and digest.
  Gossip sync itself continues to refuse a frozen checkpoint.
* `artifact/signed/envelope.rs` uses upstream `Upload::indexed` to
  authenticate the ordered payload and extract the typed metadata
  through the same reader. The local release pin stays at index 115.
  The 64 KiB limit and public-chain checks still precede decoding.
* The state-file report retains upstream account, priority, signature
  and miscellaneous readers. The status test follows the recorded
  listener change in `e3ea0203bd`. The last five bytes of the new
  status frame are `03 01 00 01 03`. Its local fork pair is [1, 0].
  The earlier expectation [115, 3] failed against these bytes.
* The engine fixture in `tests/sync_metadata.rs` builds fork 109
  through 108 synthetic freezes, using the existing fork transition.
  Altering the JSON alone is refused. A signed document cannot upgrade
  genesis. Moving the checkpoint to `.replaced-0` tests that read-only
  inspection checks the selected metadata without renaming it back.
  The process checks two verified blocks with restart between them.

## Integration blockers

The pinned main revision omitted the move accumulator argument to
`vaults.run` at `engine/evm_l1_effects.rs:499`, blocking compilation.
The file is exactly the upstream fix `dc913731f961c24c90270b83e6e8dc2b88e80b22`.
The earlier evidence check failed at the jump-table packet's
`offline.log`. Applied both corrected upstream manifests from
`c3e306f0c388e62f6cee33f52f72f05bd8711c77` and checked their files.
No original evidence log was edited. Five live i3929 references to
`main.rs` were refreshed. `make catalogue` regenerated stale data
and byte coverage and progress files. No full-scope gate was added.

## Reproduce

Use the temporary Cargo output, sysroot and QEMU setup in
[startup.md](startup.md) and [join.md](join.md). The current Linux
build selects SSSE3 in the C++ compiler. Use an SSSE3-capable CPU.
Only the source-built programs were run.

```sh
python3 -B research/work-items/RE-012-i3927-hardfork-version-check/verify.py
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo test --offline --locked -j 3 --manifest-path src/hl-node/Cargo.toml --bin hl-node --test ledger_restart --test evm_l1_effects_115 --test native_rocksdb_store --test bootstrap_gossip --test gossip_override --test offline_run --test checkpoint_extended_cross_format_115 --test checkpoint_root --test abci_state_file --test checkpoint_state_file_inputs --test client_blocks_qc_sync --test gossip_execution --test native_gossip_checkpoint --test gossip_checkpoint --test nonvalidator_startup --test cli_and_workspace --test verify_gossip --test observe_gossip --test sync_gossip --test sync_metadata --test checkpoint_evm_rocksdb_root_115 --no-fail-fast -- --nocapture --test-threads=1
cargo test --locked --offline -j 3 --manifest-path src/node-runtime/Cargo.toml --test indexed_node_metadata --test gossip_signed_artifact --test gossip_artifact_envelope --test time_lock_release --test gossip_artifact_cache --test gossip_signatures --test gossip_maps --test gossip_startup --no-fail-fast -- --test-threads=1
python3 -B -m unittest -v tests.test_hl_node_workspace_115 tests.test_i3929_hl_node_integrated_executable_115 tests.test_i3929_hl_node_sync_and_validation_115 tests.test_node_runtime_hl_node_arguments_115
python3 -B -m unittest -v tests.test_abci_call_target_closure_115 tests.test_abci_i3923_relocations_115
python3 -B -m unittest -v tests.test_abci_closure_115 tests.test_abci_i3923_field_serializers_wave1_115
export CXXFLAGS_x86_64_unknown_linux_gnu=-mssse3
cargo build --target x86_64-unknown-linux-gnu -j 5 --locked --offline --manifest-path src/hl-node/Cargo.toml --bin hl-node
cargo test --no-run -j 6 --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml --bin hl-node --test verify_gossip --test sync_metadata --test bootstrap_gossip --test sync_gossip --test observe_gossip
```

The first Zig-built Linux binary read Testnet status but failed two local
tests with SIGILL. Another process timed out waiting for a greeting.
In a separate guest the listener test stopped at ELF virtual address
`0x27376d7` in `observe-gossip`, SHA-256
`9e79d6f03b9ccbd1cb16333ef56eb4935ff8fcc5b7fd0a9b78647d8e1d5773e2`.
The compiler emitted `ud1` on the pointer arithmetic before the 16-byte
copy. The instruction sequence corresponds to Snappy's scalar
`Copy64BytesWithPatternExtension` loop at `snappy.cc:351`. This is
an inference from a stripped test binary. The new build selects the
existing SSSE3 implementation without changing vendored sources.
The compiler emitted Zig target probe warnings. Only the test VM
and temporary compiler settings changed.

## Acceptance boundary

The [Linux log](integrated-linux.log) includes the negative run and the
new build. All 27 Linux checks passed on the latter. In the isolated
loopback guest the reconstructed peers exchanged both return checks,
recovered a parent and reached the same height-2 root. Follow, restart
and signed-release checks passed separately. The public guest used
user-mode networking and no port forwarding. Status heights 827381056
and 827381187 came from Testnet. It verified the Testnet map policy in
a dry run. It did not get a public state or block.

The [host log](integrated-checks.log) includes 175 application and 25
runtime tests plus 16 focused Python tests and 14 checks from the four
ABCI modules that had failed in an earlier interrupted repository run.
The HFSX temporary directory rounded an input timestamp to seconds.
Running the runtime tests with APFS temporary files retained nanoseconds.
The field serializer verifier requires ELF. Its default rustc on macOS
emitted a Mach-O object. A temporary PATH wrapper appended
`--target x86_64-unknown-linux-gnu` to that rustc invocation. All listed
checks passed with those settings. The full repository suite remains
unverified. The logs omit compilation prefixes, normalize paths, public
root addresses, terminal returns and ephemeral ports, and collapse
repeated synthetic fork warnings. Runtime instruction addresses were
removed from the kernel diagnostic.

The source-built macOS watcher continued receiving public Testnet
status. The integrated build again received a peer-only refusal for
ClientBlocks. With the opt-in callback listeners, both roots accepted
outbound TCP but supplied neither a live greeting nor a startup snapshot.
No current Testnet signed release or paired checkpoint was available.
These observations do not establish public synchronization or native
state execution.
