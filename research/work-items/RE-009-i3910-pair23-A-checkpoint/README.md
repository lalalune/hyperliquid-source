# RE-009 #3910 A — Native RocksDB receipt for gossip checkpoints

Component `storage`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`. The edited
sources and application Cargo manifest and lockfile were the same at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. This packet addresses the
production `EvmCheckpointStore` item. No gate is requested.

## Evidence

Change types: non-ui

Proof of change: The [earlier native receipt](../RE-009-node115-i3910-a/)
only ran outside the application, with a private runtime method made public
for testing. `hl_node::gossip::NativeEvmCheckpointStore::new(&home)` now
supplies an implementation to the existing public receiver, including
`restore_admitted`. The app can construct the store before learning the
height. The [runtime](../../../src/node-runtime/src/connections/checkpoint.rs)
still selects the height, checks the marker and closes the database before
returning or cleaning up. The live engine already used the native store on
this baseline. This change leaves its separate open profile intact.

Test results: The [metadata check](check.log) finished with exit 0, including
the new test target. [Two static checks](recheck.log) agree on all 16
selected edges, including 10 RELATIVE slots, and reject a separate altered
displacement at every edge. Two builds of a host C++ header probe agree.
The [test binary](../../../src/hl-node/tests/native_gossip_checkpoint.rs)
was not linked or run in this check. The cold local C++ build was stopped
after 36 objects to avoid duplicating a coordinated Linux build.

Runtime logs: [Selected #115 instructions](trace.log), [bulk options replay](receipt-audit.log),
[host probe](options.txt), [input hashes and tool versions](recheck.log) and
[Cargo check excerpt](check.log). No captured process, peer traffic, real
snapshot or keys were used.

## Observation and interpretation

All addresses are original ELF virtual addresses. [trace.py](trace.py)
decodes six complete indexed FDE ranges from the authenticated artifact and
checks the branch sites listed below. It records the full FDE hashes and
only relevant instructions. This is a selected call trace. Dynamic dispatch
inside RocksDB, the complete CFG, compiler layout and linked-byte equality
are outside this check.

* `0x2ad9155` creates options, `0x2ad918a` passes 1, `0x2ad9197` selects
  `0x5d34c70` and the latter jumps to `0x60b2170`. The earlier
  [profile audit](../RE-009-node115-i3910-a/audit.py) reproduced the
  disabled auto-compaction flag, two levels, 2^30 stop trigger, 2^28
  target size and six write buffers. The native adapter uses
  `create_if_missing(true)`, `prepare_for_bulk_load()` and default-family
  `DB::open`. This is separate from the ordinary live cache options.
* `0x2adb052` stages each raw pair via `0x5d34a50`. The page submission at
  `0x2adbd48` enters `0x2a0e680`. At `0x2a0e697` slot `0x64e6f70` leads to
  `0x5d34d60`. The constructor requests 24 bytes and writes zero to the six
  bytes at +0 through +5, 4 to the word at +8 and zero to the eight bytes
  at +16. The wrapper passes that pointer unchanged in RSI at `0x2a0e6bc`,
  the batch in RDX and the handle at +0x30 in RDI. Slot `0x64e6f78` at
  `0x2a0e6c2` resolves to `0x5d34410`.
* [The probe](write-options.cc) checks the eight public `WriteOptions`
  offsets and size in the pinned 8.1.1 headers. Their defaults produce
  `24 0 0 0 0 0 0 4 0`. Field names are inferred by comparison with
  `rocksdb/include/rocksdb/options.h` and `db/c.cc`. In particular both
  `sync` and `disableWAL` are false. This supports one `DB::write` per
  accepted page, preserving order and the default WAL behavior. No
  persistence across power loss follows from these flags.
* `0x2ad965e` reaches `0x5d34700` after clearing both range pairs. The
  application compacts the entire shard. `0x2ad9768` reaches `0x1505a50`,
  which passes the empty span at `0x1505b27..0x1505b37` into `0x15024a0`.
  The call at `0x150264b` resolves to `0x1502da0`. The adapter uses the
  existing [staged writer](../../../src/node115-db/src/db_home/publish.rs)
  and its external `mv` rather than the old probe's direct file write.
  The existing runtime ignores publication errors.
* Stale height, receipt failure and post-receipt rejection call `0x1561530`
  at `0x2ad90dc`, `0x2ad9d82` and `0x2ada402`. The adapter uses the
  existing native `remove_stale` retry schedule. The tree must be privately
  owned by the caller. Absolute-path, canonical height and symlink checks
  are local guards. They do not model additional target behavior or
  protect against concurrent changes in an untrusted tree. As in other
  offline adapters, the selected home stands in for the configured
  staging base.

## Reproduce

Run from repository root with the proposed files applied, verified #115
inputs and `work/index/node-115-fde.tsv` present. The original validation
used Python 3.12.14, Capstone 5.0.7, pyelftools 0.33, Apple Clang 21 and
rustc 1.95.0. The x86-64 syntax-only check uses the macOS SDK. Host probe
results are a header comparison with the ELF, not a Linux build claim.

```sh
set -eu
E=research/work-items/RE-009-i3910-pair23-A-checkpoint
V=src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb
D=$(mktemp -d)
clang++ -std=c++17 -O2 -arch x86_64 -fsyntax-only -I"$V/include" "$E/write-options.cc"
clang++ -std=c++17 -O2 -I"$V/include" "$E/write-options.cc" -o "$D/options"
"$D/options" | diff -u "$E/options.txt" -
python3 "$E/trace.py" | diff -u "$E/trace.log" -
python3 research/work-items/RE-009-node115-i3910-a/audit.py | diff -u "$E/receipt-audit.log" -
```

For the separate local metadata check the patched source lived below
`$D/src`. `LIBCLANG_PATH=/Library/Developer/CommandLineTools/usr/lib` was
used. `ROCKSDB_LIB_DIR` and `SNAPPY_LIB_DIR` pointed to the vendored C++
build's `target/debug/build/librocksdb-sys-*/out` while the independent
Cargo check used a different output directory. This allows processing
the generated bindings without linking the incomplete native library.
For an ordinary offline verification with full native compilation use a
fresh target directory and leave those library overrides unset.

```sh
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="$D/target"
unset ROCKSDB_LIB_DIR SNAPPY_LIB_DIR
cargo +1.95.0 check --locked --offline --manifest-path src/hl-node/Cargo.toml --test native_gossip_checkpoint
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test native_gossip_checkpoint -- --test-threads=1
```

## Remaining work

The five tests use synthetic pages and an application-level synthetic
decode/capture. They cover nonempty pages with duplicate and binary keys,
empty keys and values, height 0 and u64::MAX, marker publication, reopen,
pruning, a malformed or interrupted second page, root mismatch and path
controls. Unix controls separately kill a rebuilt test child after two
acknowledged writes and truncate the stopped writer's final WAL fragment
by one byte in a different private tree. This is a torn-record simulation,
not an interruption observed inside a write syscall.

No successful native execution is credited here. The next step is to run
the focused test in the Linux integration build. An authenticated #115
fixture, full restore and state-root handoff, complete data and helper
matching, and the remaining storage code comparisons still need review.
No comparison window, mask or registry change is proposed.
