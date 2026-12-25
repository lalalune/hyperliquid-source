# RE-012-peer-ingress · Startup state request and authenticated receipt

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Integration base `e9cf08d708c738b2955019a148decb7c9512349d`.
Question for hl-node and node-runtime — can a non-validator with no
checkpoint request one, authenticate it and check the Exchange root using
the continuation of the same peer connection?

## Evidence

Change types are non-UI. The [operator instructions](../../../src/hl-node/README.md)
describe the explicit Unix non-validator command. The initial observer
only requested live blocks. The library already reconstructed startup
peer selection, greeting admission, the EVM receiver and quorum checks.
The executable had no path joining them to the named checkpoint reader,
RocksDB and full paired-root check. The only runtime change exposes the
existing receiver to an application-supplied frame reader. The receiver
body and all wire, quorum, hash and storage implementations are unchanged.

[Target records](startup-target.txt) are unmasked objdump and relocation
excerpts and literal file offsets for this digest. FDEs bound the queries.
These are observations at particular sites, with no byte-match credit.

* [Startup state admission](../RE-012-node115-gossip-state-admission/)
  selects a state greeting even when split-client mode is configured.
  The stores at `0x2af4ce0` and `0x2af4ce9` and call at `0x2ad7ff7`
  drive the existing missing-checkpoint path. One shuffled root is
  consumed per attempt. Only Kind0 carries an admissible state.
* At `0x158813c` the chain selects an entry in the base URL table.
  The relocations for entries 2 and 3 refer to `0x4683de` and `0x457e20`,
  with lengths 40 and 32 from `0x457900`. The format at `0x43aa84`
  joins the base directly to the relative path. The active suffix is at
  `0x433785`, the indexed format at `0x439f00` and the curl format at
  `0x4345ba`. A guessed URL with an extra Testnet segment returned
  HTTP 403. Using the table and the [artifact reader](../RE-012-node115-gossip-artifact-retry/)
  gave HTTP 200, index 16 and two first-list signatures and one
  second-list signature over a 92-entry Testnet policy. The signed
  fraction was zero. The first quorum check still applies to maps.
  This policy index is independent of release index 115 and of the fork.
* The [list](../RE-012-node115-gossip-signer-quorum/) and
  [map](../RE-012-node115-gossip-map-quorum/) checks cover the height
  and L1 hash. The linked hash at `0x2ad8dc1` commits to the original
  serialized bytes and the asserted ABCI digest. Only an admitted reply
  can open the private staging directory or submit pages.
* The [EVM receiver](../RE-012-node115-gossip-evm-checkpoint/) consumes
  pages through Done, compacts the database and attempts its marker.
  The [join](../RE-012-node115-gossip-joined-digest/) checks persisted
  height, chain and the root after capture. See `0x56469fe`, `0x5646ba8`,
  `0x5646bdb` and `0x5646c7d`. Error cleanup at `0x2ada3d2` can run
  even after the marker.

## Inferred choices and limits

The [CLI bridge](../../../src/hl-node/src/observe/bootstrap.rs), its
[artifact adapter](../../../src/hl-node/src/observe/bootstrap/policy.rs)
and the changed entry points are marked INFERRED. These are local policies.

* Dry runs and loopback-only configurations never download. A present
  but invalid local policy stops the command. The public path uses curl
  with fixed hosts, a 4 MiB read limit, no shell or redirects, and the
  recovered retry and signed-index checks. Publication stays in memory.
  Failure to fetch and authenticate a policy closes the map path. The
  CLI never installs the empty fallback as an authenticated policy.
* One pass over the startup roots. Initial deadline 60 s. The local
  256 MiB greeting and charged EVM budgets are below the target's
  4,000,000,000 and 100,000,000,000 byte ceilings. Each EVM frame
  retains the 4,000,000 byte native limit with a 60 s read deadline.
  The page loop has a shared 600 s read deadline. Snapshots larger
  than these limits remain unsupported.
* Decode the strict named subset before receipt. The native worker can
  decode in parallel. Reject rows outside supported Ea, Ec and Es
  encodings or outside strict iterator order. Require the marker,
  reopen the actual RocksDB shard and rebuild all three LtHashes.
  The projection requires 16 Locus children and all 59 Exchange slots.
  This checks the reconstructed projection, without claiming that it
  covers every production variant or reproduces the entire state builder.
* Require a fresh directory under a trusted parent. Publish the staged
  tree by rename only after agreement with the quorum-linked root.
  Cleanup of unpublished files is best effort. No execution, freshness
  or fork compatibility claim follows from receipt. There is no automatic
  conversion into the local engine, and no predecessor digest is inferred.

## Validation and remaining work

[Native logs](startup-checks.log) contain 154 hl-node checks, 54 runtime
checks and 16 Python checks. One startup timestamp test on HFS+ rounded
a nanosecond to a second. The same unmodified test passed on APFS.
The positive transport test supplies synthetic test-only vote outcomes,
sends a 36,144-byte named fixture, an account page and Done over one
socket and reopens the marked database. Separate executable tests reject
unsigned lists and maps, incorrect greetings, invalid policy and existing
destinations. Corruption, omission and root mismatch cannot publish a pair.
The two earlier [ABCI failures](named.md) recurred in a separate run of
nine controls. Both are outside this
change. No full-suite pass is claimed.

[Authorized public observations](startup-live.log) use the source-built
non-validator on Testnet. The signed policy passes and a changed payload
or wrong chain fails. Both root connections closed without a complete
state greeting, including with the optional listeners. No successful
callback was logged. The cause of the remote close is unknown. Status
heights advanced, and ClientBlocks returned a peer-only error. No public
snapshot, verified public block, current trusted Testnet release metadata,
post-block network root or full synchronization has been demonstrated.
No captured executable, keys, chain actions or paid dataset were used.

## Commands and Linux validation

Run at the repository root. The objdump queries use the FDE rows from
`make index fde-index` with GNU binutils 2.47.20260726. No target byte
normalization was applied.

```sh
{ shasum -a 256 artifacts/node/115/{hl-node,node_metadata.json}; objdump --version | head -1; head -1 work/index/node-115-fde.tsv; for addr in 2af45f0 2ad7140 56467d0; do
row=$(grep "^0x${addr}[[:space:]]" work/index/node-115-fde.tsv)
echo "$row"
objdump -d -w -M intel --start-address=0x${addr} --stop-address=$(echo "$row" | cut -f2) artifacts/node/115/hl-node | grep -E '^[[:space:]]+(2af4ce0|2af4ce9|2ad7ff7|2ad87fc|2ad8842|2ad8dc1|2ad8f28|2ad965e|2ad9768|2ad9e70|2ada3d2|56469fe|5646ba8|5646bdb|5646bf0|5646c7d):'
done; }
{ for addr in 15880c0 1535930 50d96c0; do
row=$(grep "^0x${addr}[[:space:]]" work/index/node-115-fde.tsv)
echo "$row"
objdump -d -w -M intel --start-address=0x${addr} --stop-address=$(echo "$row" | cut -f2) artifacts/node/115/hl-node | grep -E '^[[:space:]]+(15880fc|158813c|1588146|15881a9|1588212|15882a6|1535c20|50d9855|50d98b6|50d99c3):'
done
readelf -rW artifacts/node/115/hl-node | grep -E '^00000000063ff6(10|18|20|28) '
python3 - <<'PY'
from pathlib import Path
data=Path('artifacts/node/115/hl-node').read_bytes()
for a,n in [(0x457900,32),(0x4683de,40),(0x457e20,32),(0x9188e2,15),(0x433785,10),(0x439f00,11),(0x43aa84,5),(0x4345ba,15)]:
    print(hex(a),repr(data[a:a+n]))
PY
}
```

Rust 1.95.0, incremental compilation off and dev debug info off. The
macOS runs used a temporary Cargo target directory. The third runtime
command also ran with temporary files on APFS.

```sh
cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml --bin hl-node --test bootstrap_gossip --test gossip_override --test offline_run --test checkpoint_extended_cross_format_115 --test checkpoint_root --test abci_state_file --test checkpoint_state_file_inputs --test client_blocks_qc_sync --test gossip_execution --test native_gossip_checkpoint --test gossip_checkpoint --test nonvalidator_startup --test cli_and_workspace --test verify_gossip --test observe_gossip --test sync_gossip --test sync_metadata --test checkpoint_evm_rocksdb_root_115 --no-fail-fast -- --nocapture --test-threads=1
cargo test --offline --locked -j 4 --manifest-path src/node-runtime/Cargo.toml --test gossip_artifact --test gossip_artifact_cache --test gossip_artifact_envelope --test gossip_artifact_retry --test gossip_signed_artifact --test gossip_candidates --test gossip_listener_replies --test gossip_maps --test connections_and_local_state --no-fail-fast -- --nocapture --test-threads=1
cargo test --offline --locked -j 4 --manifest-path src/node-runtime/Cargo.toml --test gossip_signatures --test gossip_startup --test gossip_replay --no-fail-fast -- --nocapture --test-threads=1
python3 -B -m unittest -v tests.test_hl_node_workspace_115 tests.test_i3929_hl_node_integrated_executable_115 tests.test_i3929_hl_node_sync_and_validation_115 tests.test_node_runtime_hl_node_arguments_115
```

The Docker builder's filesystem went read-only, preventing a fresh native
Linux build. No shared daemon restart or repository build changes were
needed. The [Linux log](startup-linux.log) records the cross-built GNU
x86-64 executable, a separate hash for its verified signer input, and
the guest runs. Rust 1.95.0 used the installed x86_64-unknown-linux-gnu
standard library. The C, C++ and archive tools were Zig 0.14.1 targeting
x86_64-linux-gnu.2.36, with libc++, Debian bookworm libssl-dev and libssl3
3.0.20-1~deb12u2. The compiler wrappers removed the redundant Rust target
flag. The linker stripped debug info. Cargo emitted target probe warnings.
Temporary storage ran out during the first link. Moving the compiler
cache freed space and the repeat link succeeded. This configuration
checks executable behavior. The version banner is reconstructed data,
so the SHA-256 of the built ELF identifies the run.

```sh
cargo build --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml --bin hl-node
cargo test --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml --no-run --bin hl-node --test bootstrap_gossip --test observe_gossip --test sync_gossip
```

QEMU 11.1.0 booted the Debian 6.1.0-50-cloud-amd64 kernel and an ephemeral
initramfs with the binaries, matching libraries and the signed public
policy. The external runs used user-mode networking with no port forwards.
They invoked Testnet `run-non-validator` with `--bootstrap-gossip snapshot
--dry-run`, `--observe-gossip status` and `--bootstrap-gossip snapshot`.
The guest reported 827348329 before the state requests and 827348541
afterwards. It found no snapshot. The block exchange tests ran on
loopback in a separate guest with no external NIC. Each test executable
ran with `--test-threads=1 --nocapture`. No machine state or downloaded
artifacts are part of the change.

All 17 guest checks passed. The two-peer test observed both return
checks, admitted the receiver and recovered the missing parent from the
same sender. Both local states agreed at height 2. Restart and reconnect
tests passed separately. These results are scoped to the synthetic
cluster. They do not establish public peer admission.
