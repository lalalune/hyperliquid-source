# RE-009 / #3910. Native archive submissions and readback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Work covers the RPC shard of `src/hl-node/src/engine.rs`, the conversion
in `evm_blocks/archive.rs`, the `node115-db/archive-block` reader and
writer, and their Rust integration tests. The captured executable was
only read as data. No key material, live ledger, or chain actions were used.

## Observations and inference

The [ordered submit comparison](../RE-009-i3910-pair23-B-archive-submit/README.md)
covers `0x5b57860`. At `0x5b57909`, `0x5b57973` and `0x5b579af` the first
submission is indexed by the supplied block hash, the middle loop by
signed transaction hashes in body order and the last by the block height.
The three key prefixes are `En`, `Et` and `Eb`. Height suffixes are big
endian. The first two payloads encode the height and the height/index pair
as compact MessagePack. Each submission has its own outcome. A failing
write is dropped before the next write. The block encoder path at
`0x5828d26..0x5828d8b` can submit an empty value on serialization failure.
Replacing a height does not clean up other reverse-index entries in this
loop. Optional side files and pending-key tracking are outside this call.

[The reader](../RE-009-i3910-decode-reference/README.md) at `0x1968f20`
passes binary mode into its map paths at `0x19698d0` and `0x196a5e8`.
The encoder, reader and engine now share the typed named MessagePack row.
The engine's separate checkpoint serialization stays separate. Live writes
use the transaction hashes already held by the execution store. A restored
wire pair recomputes its hash because its cache was never serialized.
The live engine writes one native batch per row. Recovery reconstructs
the expected key set from the execution store using the same row builder.
The engine's recovery policy is a project integration decision.

The conversion covers the engine's admitted legacy, access-list and
dynamic-fee transactions, sealed headers, ordinary receipts including logs,
and system records with their supplied sender. The execution store carries
neither system receipts nor read-precompile traces. Those fields use
`None` and an empty collection. Other wire variants can be read by the
archive crate without being constructible by this engine. This is a limit
of the conversion. No arbitrary historical block re-encoding claim is made.

## Independent and native checks

* [compare.py](compare.py) pins the interpreter export by digest, decodes
  the Rust trace and compares each attempted key, value and failure in
  order. [compare.log](compare.log) covers 119 events and 838 attempts,
  including 240 injected failures. All 119 En, 600 Et and 119 Eb attempts
  agree. Nine damaged traces fail. The interpreter supplies an opaque block
  payload here. This tests ordering and error continuation. It does not
  establish the contents of that payload.
* `evm_block_seal.rs` reads the actual native database after executing the
  four existing offline fixtures. The blocks have 0, 5, 130 and 16 ordinary
  transactions. The readback checks the block and reverse indexes, signed
  rows, receipts, gas and logs, as well as the three separate system records.
  The test checks that system hashes are absent from the signed index.
* The Linux archive test limits WAL writes to 65,536 bytes. A real
  `SIGXFSZ` terminates one child. A second ignores that signal and returns
  through the error path. On both reopens the completed index prefix is
  visible, the incomplete last row is absent and a subsequent submission
  repairs it. [wal-first.log](wal-first.log) records an incorrect initial
  post-close length assumption. RocksDB trimmed the failed fragment to
  1,114 bytes on orderly close. The final test observes the limit before
  closing, bounds the post-close size and checks the database contents.
  See [wal-retest.log](wal-retest.log) and [ten repetitions](repeat.log).
  These trials are distinct from [checkpoint SIGKILL, restore and
  prune](../RE-009-i3910-native-receipt/README.md). Neither models a power
  failure or a guarantee of durability across all filesystems.

## Reproduce from the repository root

Use the locked Rust 1.95.0 Linux toolchain with the offline registry,
Clang and the project's native build prerequisites. The trace is captured
from Rust test output. The comparison also runs without a new build.

```sh
p=research/work-items/RE-009-i3910-native-archive
a=src/node115-db/archive-block/Cargo.toml
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_DEV_DEBUG=0
mkdir -p work/receipt
export CARGO_TARGET_DIR="$PWD/work/receipt/target"
python3 -B "$p/compare.py"
cargo test --locked --offline --manifest-path "$a" -- --test-threads=1
cargo test --locked --offline --manifest-path "$a" --features async-reader,archive-index -- --test-threads=1
cargo test --locked --offline --manifest-path "$a" --features async-reader,archive-index --lib -- submit::tests::archive_batch_trace --exact --nocapture --test-threads=1 >work/receipt/batch.log 2>&1
grep -Eo 'batch [0-9]+ .*' work/receipt/batch.log >work/receipt/batch.txt
python3 -B "$p/compare.py" work/receipt/batch.txt
cargo test --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml -- --test-threads=1
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test native_receipt --test evm_block_seal --test evm_whole_blocks --test evm_rpc_synchronized_ops_w2 --test evm_restart --test evm_blocks_and_rpc --test native_gossip_checkpoint --test checkpoint_kill --test native_rocksdb_store --test gossip_checkpoint --test nonvalidator_startup --test checkpoint_evm_rocksdb_root_115 -- --test-threads=1
```

[The source manifest](src31native.sha256) records the measured overlay on
`d006327f3146cf142722e74f41c89d6e11af4d9e`. [The Linux
run](linux31native.log) checks those hashes and the target digest on a
cache warmed by the earlier runs. The log identifies the underlying Git
tree before the source overlay. It records 35 default archive tests, 46
with the specified features, 22 checkpoint crate tests and 64 selected
node integration tests. These configurations overlap. Later changes to
the checkpoint decoding tests have their own replay.

[resolution.log](resolution.log) records the original Serde conflict
with the local stage path abbreviated. Exactly the two locked patches
1.0.228 and 1.0.229 are permitted by the archive manifest, so its standalone
build and the node's vendored build can each retain their existing lock.
[first-build.log](first-build.log) predates the integrated run. The first
[cache reuse](linux29h.log) after staging a tarball left stale map behavior.
Rebuilding the archive package produced [the passing run](linux29i.log).
The [next upstream snapshot](linux30a.log) failed to compile the node at
an unrelated vault call missing an argument. The later upstream fix is in
the measured base. The failed logs are retained for provenance.
