# RE-009 #3910 — native EVM checkpoint receipt

Can the existing startup receiver put opaque pages into a real RocksDB,
compact on Done and publish a discoverable marker without the file-backed
fixture? Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial main bf0aa906413e5f939677e90712503e713629347f, replay 2014a59d0c9c9b36d5c2e21766adff8f8faa6645.
Change type non-UI. Independently authored Rust, MIT.

## Scope and prior work

The supplied lalalune #3910 checklist is partly stale. Main already has
rocksdb in src/hl-node/Cargo.lock and tests/checkpoint_kill.rs under that
crate. The remaining receiver item is valid. The trait and lifecycle in
src/node-runtime/src/connections/checkpoint.rs take an injected store.
src/hl-node/tests/gossip_checkpoint.rs implements it with a fixture.
NativeShardKvStore in src/node115-db/rocksdb-checkpoint/kv.rs exposes
ShardKvStore with shard-specific options. It does not implement this
receipt contract. This assessment uses the supplied issue snapshot and
local checkout only. Hosting status was not queried.

[Prior receipt evidence](../RE-012-node115-gossip-evm-checkpoint/README.md)
bound the plain open, marker and cleanup. [Page evidence](../RE-012-node115-gossip-evm-receive/README.md)
bound raw batch insertion, charge and rejection. New here are the concrete
native trait implementation in store.rs, the explicit bulk-load option
comparison and the offline integration of those steps with the existing
receiver. The store can be constructed with NativeReceipt::new(&home, height)
and passed to home.receive. No shared source or production caller changed.

## Static observations and interpretation

audit.py checks the artifact hash, decodes from indexed FDE starts and
checks selected call operands. See offline.log for the instruction and
relocation records. research/catalogue/seed-candidates.json has no seeds.
The receiver is part of 0x2ad7140..0x2adce3a. At 0x2ad9185 ESI=1 precedes
the call via 0x64e7378. 0x2ad9197 calls via 0x64e7380 to 0x5d34c70,
which jumps to 0x60b2170. Its stores include these values.

| Offset | Stored value | Interpretation from vendored Options::PrepareForBulkLoad |
| --- | --- | --- |
| 0x290 | 6, 1 | write buffer count and minimum to merge |
| 0x318, 0x320 | 2, 2^30, 2^30 | levels and first two L0 triggers |
| 0x518 | 2^30 | stop writes trigger |
| 0x540 | 1 | automatic compaction disabled |
| 0x358 | 2^60 | maximum compaction bytes |
| 0x368 | 16 zero bytes | soft and hard pending limits |
| 0xdc, 0xd4 | 4, 2 | background flushes and compactions |
| 0x328 | 2^28 | target file size base |

The field names are inferred from the combined values in
src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/options/options.cc
and the C wrapper in db/c.cc. This motivates create_if_missing(true)
followed by prepare_for_bulk_load() on default options. The test checks
five resulting settings in the OPTIONS file before reopening. The plain
open at 0x2ad9269 goes through 0x2a0e110. 0x2adb052 stages raw pairs,
0x2adbd48 calls 0x2a0e680 once per accepted page. We use DB::write with
default write options. Done zeroes four range arguments at 0x2ad9655,
calls via 0x64e6f68, then attempts marker publication via 0x64e09e0 at
0x2ad9768. The runtime owns page admission, ordering, file checks, ignored
marker errors and cleanup. The backend binds paths to a caller-selected
height as an independent guard. It assumes an exclusive trusted local
tree and does not defend against concurrent directory substitution.

## Replay from repository root

```sh
p=research/work-items/RE-009-node115-i3910-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

The scratch manifest uses the application's offline patches. The runtime
copy widens only receive_from visibility for deterministic in-memory input
and keeps its external conversion module available. Native RocksDB 8.1.1
is built from vendored source through rocksdb 0.21.0 with two Cargo jobs.
The first attempt lacked the relative conversion import and timed out
during C++ compilation. A scratch-only compiler wrapper reused completed
objects from this build after timeout. A clean replay needs no wrapper.
Only rebuilt code runs. No sockets or captured process are involved.

## Results and limits

See offline.log for the raw test output. Six entries incur 192 descriptor
bytes plus 17 payload bytes. Distinct and repeated binary keys, including
an empty key and value, exercise replacement within and across pages.
Reopening read-only must yield exactly three ordered entries. Height zero
covers a rejected empty batch and an injected read error after a valid
page. Both remove the failed height and preserve a sibling. Done alone
covers existing regular and obstructed marker paths. A missing manifest
referenced by CURRENT must fail native open. This last control calls open
directly because normal receipt removes the stale directory first.

These are synthetic inputs and static reference observations. No claims
about authenticated snapshots, process interruption, WAL durability,
error string identity, exact native options layout, state-root handoff,
network framing or byte identity. No registerable window or gate change.

make doctor reported Rust 1.95 and no Ghidra. make verify verified the
artifact signatures and 39 imports but timed out in tools/verify_packets.py.
The full packet suite remains unverified. The local test command was
`CXX="$PWD/work/i3910-a/resume-cxx" bash "$p/replay.sh"` after the timeout.
The temporary wrapper used c++ for missing objects. Use the ordinary
command above for a fresh build.
