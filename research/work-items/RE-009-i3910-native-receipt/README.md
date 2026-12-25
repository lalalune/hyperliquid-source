# RE-009 / #3910. Receiving an EVM checkpoint into a native database

- Component `storage`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- The first implementation was measured at `0c24c1ca1c1b529b1610eaa5007a99df342ea32c`.
  Its paths and hashes are in [native.log](native.log). The [current Linux
  run](stream.log) identifies the 14 source and build inputs on top of
  `1a44c5446b56342ae2f52e78b93bf332fdf78dd0`.
- Question. Which database and publication operations run between an admitted
  state reply and startup restore? The call sites and constants below are
  observations. Names, the source-level types and reconstruction of their
  combined behavior are inferences. No progress gate requested.

## Evidence

`audit.py` verifies the artifact digest and 18 .eh_frame extents. `static.log`
gives the instruction bytes, virtual addresses, GOT addends, constants and
per-extent SHA-256s. The check covers 23 indirect calls, 11 direct calls and
12 branches within the listed ranges. It does not cover the full startup CFG.
The following sites are in the FDE beginning at 0x2ad7140.

* Directory tests, the remove_dir diagnostic and cleanup calls precede option
  setup. See 0x2ad8fcb, 0x2ad8fde and 0x2ad90ac..0x2ad90dc. Corroborating
  cleanup sites occur at 0x2ad9d52 and 0x2ada3d2.
* At 0x2ad9155..0x2ad9197 options are allocated, create-if-missing is enabled
  and the bulk-load preparation helper is called. The 0x2ad91b3 call and
  0x2ad91cf byte store select the EVM directory variant. At 0x2ad9269 the
  default open path is 0x2a0e110. Compare the independent caller and wrapper
  analysis in RE-009-i3910-receipt-open.
* 0x2adbd48 submits through 0x2a0e680 and tests the result. At 0x2ad9655
  both compaction bounds are null with length zero. The 0x2ad9724 and
  0x2ad9749 calls construct the marker path with variant 2. At 0x2ad9768
  the call through 0x64e09e0 reaches 0x1505a50. Its file check and transfer
  to 0x15024a0 explain the empty staged marker. At 0x2ad976e..0x2ad9779
  the non-null result goes to a drop call. Publication is best effort.
* The independently compiled C++ probe uses the actual linked RocksDB 8.1.1
  headers and library from the Rust build. All 66 written bytes across 14
  option fields match, including the two qwords loaded through RIP-relative
  references and the 16-byte zero store in 0x60b2170..0x60b21ea. The probe
  resolves a naming ambiguity in RE-009-node115-i3910-a. Offset 0x518 is
  level0_file_num_compaction_trigger and 0x320 is level0_stop_writes_trigger.
  Both receive 2^30. It would be impossible to distinguish them by value alone.

The range checks reject shifted FDE ends, changed call displacements, relative
addends and constants, and missing or corrupted option fields. See `static.log`.
Comparison is literal for these facts. No text mask or function credit is taken.

## Implementation and comparison

The two restore entry points in `src/hl-node/src/cli.rs` and
`src/hl-node/src/cli/evm_checkpoint.rs` share peer selection and admission.
Only the admitted height may be replaced. The native implementation maps
the existing receipt protocol to `src/node115-db/rocksdb-checkpoint/kv.rs`,
one real WriteBatch per nonempty page, full-range compaction and the existing
staging and publication helpers. It assumes a trusted, exclusively held
directory tree. Checking for empty roots and rejecting unrelated path strings
are local guards. They do not establish symlink isolation or binary behavior.

The synthetic greeting, reduction input and expected digest are in
`src/hl-node/tests/native_receipt.rs`. The test state builder recognizes only the tiny
test array. The tests supply a duplex byte stream, quorum, state builder and capture
callbacks. They use disposable local directories, real native RocksDB, GNU
cp and mv, and child processes. They never run a captured executable, perform
a network exchange or require a private key.

The suite checks an existing regular marker, a failed move and retained staged
file, reopens across hard-link restore and pruning, duplicate keys, admission
failure, wrong digest, corrupt MANIFEST, a blocked open and isolation of
sibling heights. A child killed after two submissions before Done leaves no
marker. Reopening recovers complete batches and retry replaces the directory.
Truncating the last WAL fragment cannot expose half of that batch.

On Linux a fresh child lowers only its own file limit to 65,536 bytes after
the first successful write. Default SIGXFSZ leaves a partial WAL and recovery
retains the prior value. With the signal ignored, the write error reaches
cleanup. Early attempts applied the limit too soon or also limited a regular
output log. `fault-development.log` retains excerpts and hashes. The corrected
test captures output through pipes. `repeat.log` records twenty passes.

## Admitted stream and page bounds

[The first framed run](framed.log) started with an already decoded reply.
The [current receiver](../../../src/hl-node/src/cli/evm_checkpoint.rs) takes
an unbuffered duplex stream from a connector. The existing selector supplies
the peer, deadline and state request. It sends the three bytes 01 00 00 in
a five-byte frame header and checks the response before touching a database.
See [greeting admission](../RE-012-node115-gossip-state-admission/README.md)
at 0x2b6846e, 0x2b686fc, 0x2b68784 and 0x2b68885. The state limit is
4,000,000,000. The greeting and subsequent pages share the same stream.

[Two synthetic wire tests](../../../src/hl-node/tests/native_receipt.rs)
force two-byte writes and check the exact outgoing frame even when the
live peer configuration enables splitting. A partial write, invalid tag,
oversized header and oversized LZ4 declaration leave a prior checkpoint
intact and the next page unread. A 4,000,001-byte greeting with a valid
prefix succeeds. The following page at that length fails at its header.
This distinguishes the greeting budget from the per-page budget.

Exactly the height accepted by the common quorum path is passed to
`NativeEvmCheckpointStore::for_height`. A separate staging base remains
possible. The open and marker paths use the common metadata probes with
build-mode initialization. This reuses the [native store and its path
validation](../RE-009-i3910-pair23-A-checkpoint/) with an additional bound
on replacement. The connector, quorum and subsequent state builder are
injected. No live connection or validator action is involved.

In [the receiver](../RE-012-node115-gossip-evm-receive/README.md), 0x2ad93a3
and 0x2ad94f8 bound both reading and decoding. See the [page decoder at
0x26ff830](../RE-012-node115-transport-evm-decode/README.md). The wire size,
declared LZ4 output size and bincode budget each use 4,000,000 bytes.
A literal Done frame with permitted padding ends the stream before the next
header. A plain header one byte too large fails before its payload. The LZ4
limit applies after reading the compressed frame. Both failures remove the
partial database. A row with an empty key and 3,999,972 value bytes reaches
the bincode limit, yet contributes 4,000,004 bytes under the database's
two-slice accounting. One extra value byte fails before publication.

## Restart controls

The earlier timer could [kill all forty writers before a save](zero-progress.log).
Thirty attempts now wait for the first completed same-height replacement
using a child marker. Ten still allow interruption during startup. All
forty require a killed child and a valid reopen. On Linux each child must
terminate with SIGKILL. A newly acknowledged replacement has to survive.
The [initial assertion](replacement-failure.log) bounding the age of every
previous value to one height was false. The [observed restart](trace.log)
went from (21,20) to (22,20) on attempt 12. An interruption during the
first save of successive restarts can leave the prior replacement intact.
The test checks each transition, including the paired latest-height value,
and requires progress through at least thirty heights.

## Reproduce

Run from the repository root on Linux x86-64 with the locked dependencies,
libclang, util-linux prlimit, GCC 13, GNU coreutils, libbz2.so.1.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use an empty target directory
for the test build so each library glob in the probe resolves once.

```sh
set -eu
p=research/work-items/RE-009-i3910-native-receipt
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$PWD/work/receipt/target"
export LIBCLANG_PATH="$(dirname "$(find /usr/lib/llvm-*/lib -name 'libclang.so*' | head -1)")"
make fde-index reproduce
python3 -B "$p/audit.py" > work/receipt-audit.log
cmp "$p/static.log" work/receipt-audit.log
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test native_receipt --test native_gossip_checkpoint --test checkpoint_kill --test native_rocksdb_store \
  --test gossip_checkpoint --test nonvalidator_startup -- --test-threads=1
sh "$p/layout.sh" > work/receipt-layout.log
cmp "$p/layout.log" work/receipt-layout.log
cargo test --locked --offline --manifest-path src/node115-db/archive-block/Cargo.toml --features async-reader,archive-index -- --test-threads=1
cargo test --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml -- --test-threads=1
for n in $(seq 1 20)
do
  cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
    --test native_receipt a_file_limit_interrupts_a_real_wal_write_and_exercises_submission_failure -- --exact
done
for n in $(seq 1 12)
do
  cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
    --test checkpoint_kill killed_writer_always_reopens_and_never_loses_a_height -- --exact
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[The stream run](stream.log) passed 48 node, 28 archive and 8 native
database tests. [The earlier framed run](framed.log) passed 46, 28 and 8 respectively. The layout digest still agrees. The compiled test binaries
also passed 20 additional file-limit trials and 12 series of 40 kills using
the same tests as the Cargo commands above. An [earlier lock failure](archive-lock-failure.log)
was on 3ec973d625. The later base contains the updated archive lock
and all commands retained `--locked`.

The earlier `native.log` records 39/39 command and startup tests and 8/8 database tests.
`independent.log` records 39/39 tests with a second clean target on another
Linux host. Its first probe invocation lacked options.cc. After supplying the
probe, both hosts produced the same 583-byte `layout.log` with SHA-256
`0bfa013ef77e333c732dae2122bac91229fe3af0ad38a61603a3c4b1973cd5de`.
The two Rust test executables differ. The measured agreement concerns test
outcomes and the options layout. No full startup, network, power-loss,
filesystem durability, snapshot-schema or executable identity claim follows.
