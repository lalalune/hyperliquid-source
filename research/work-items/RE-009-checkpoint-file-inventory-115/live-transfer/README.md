# RE-009 #3910 · Checkpoint SST and WAL transfer

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Final verification on 1a70f4bd2b789b0efcfd14c865b3cbc3f6415391.
Initial inspection at 40f195aadea7f5b49d61665da4ffe74cbeb00788.
Controls at e701c6b2e4365d52fb990f77c23d848139e8d31d. The parent packet
classifies filenames. The base Rust crate writes its own KV files in
`create_checkpoint` and lacks the native decision for selected live rows.

## Observations

[Static output](target.txt) uses ELF VAs. Eleven indexed FDE ranges match
the linked public RocksDB builds in the native dependency catalogue byte for
byte, with no masks. Names and field meanings follow the vendored
`librocksdb-sys-0.11.0+8.1.1/rocksdb` files `db/db_filesnapshot.cc`,
`include/rocksdb/metadata.h`, `utilities/checkpoint/checkpoint_impl.cc`,
`env/fs_posix.cc` and `env/io_posix.cc` at the revision above.

* DBImpl address point 0x64c9368 plus 0x370 gives 0x5dd0dd0.
  On the in-capacity table path 0x5dd11d1 clears 25 qwords including
  trim at +0xc0. The 0xc8-byte row receives a MakeTableFileName result
  (0x5dd1241), type 2 and size (+0x48 and +0x50 relative to row start).
* At 0x5dd1edd slot +0x390 is GetSortedWalFiles. The pointer difference
  divided by eight at 0x5dd1fb3 gives the original count. The two loops
  count from one, advance even for rejected types and check type 1.
  One also rejects a log number below the minimum at 0x5dd20ca.
  Accepted WAL rows store file type 0 and the size from slot +0x30.
  Both 0x5dd22b4 and 0x5dd2ef6 set trim at next-row minus eight on
  equality with that original count. The last accepted row can therefore
  remain untrimmed if later entries were filtered.
* CreateCheckpoint installs link (0x61e2200) and copy (0x61e0fe0)
  invokers at +0x18 in the objects passed via rdx and rcx at 0x61e7454.
  With replacement length zero, 0x61e6368 tests a flag initialized to
  one before the loop. When set, untrimmed rows take the link call
  at 0x61e65f9. Trim takes 0x61e6810 directly to copy with the flag
  still set. The copy paths pass the size through r8 to the invoker,
  which loads it at 0x61e101f and calls CopyFile at 0x61e12e2.
* For the POSIX backend, GetFileSystem (+0x2c8) and slot +0x140 at
  address point 0x64d02e0 resolve the link operation to 0x5ffe250.
  The PLT relocations identify link and __errno_location. Success
  returns zero. Errnos 18 (EXDEV) and 95 (ENOTSUP) yield status 3.
  Other failures reach 0x6018080 whose four result stores have low
  byte 5. The callback forwards the status at 0x61e25eb.
* Status 3 at 0x61e6649 takes 0x61e68a0 to 0x61e6380, clearing the
  flag at 0x61e638b before copying this row. The loop back edge to
  0x61e5d88 skips initialization. Other link results for unchanged
  untrimmed rows and the copy result reach the status test at
  0x61e5edf. Nonzero exits with that code at 0x61e64d8.

## Rust projection and limits

`rocks_db::checkpoint_transfer::transfer_live_files` dispatches callbacks
for one ordered SST/WAL inventory. It forwards the supplied size, including
zero, without interpreting CopyFile's size rules. The caller supplies the
original WAL position predicate and Linux link errors. The tests use ordinal
IDs, size boundaries and injected errors only. No storage contents are assumed.

This projection starts with linking enabled. It cannot account for intervening
omitted file types that themselves disable linking. It does not enumerate,
filter or open files, model other filesystem providers, reconstruct full status
objects, or change KV checkpoint publication. Actual runtime dispatch, copy
completion, durability and Rust machine-code equality remain unverified.
Next connect the original sorted WAL positions when an inventory producer
exists. No gate changes.

## Reproduce offline

From the repository root with the verified artifact and `make index fde-index`
outputs. GNU binutils 2.42, Python 3.12.3. The extractor checks .text at
VA minus 0x1000 and reads .rodata at equal offsets. It selects instructions
from full disassembly and removes nearest-symbol annotations.

```bash
set -eo pipefail
p=research/work-items/RE-009-checkpoint-file-inventory-115/live-transfer
bash "$p/target.sh" | diff -u "$p/target.txt" -
export CARGO_TARGET_DIR="$PWD/work/w6/target" TMPDIR="$PWD/work/w6/tmp"
mkdir -p "$TMPDIR"
cargo +stable -V
rustc +stable -V
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml \
  --test checkpoint_transfer --test checkpoint_file_inventory --test checkpoint_current
```

Cargo and rustc 1.97.1, debug profile. Logs retain compiler diagnostics or
test output, omitting build paths. With the same new test on the
[base](before.txt) the import fails. Independently substitute the following
in `src/node115-db/src/rocks_db/checkpoint_transfer.rs` and rerun.

* [Any errno](permissive.txt) changes `Some(18 | 95)` to `Some(_)`.
  EPERM incorrectly reaches copy.
* [Retry](retry.txt) changes `try_links = false` to `try_links = true`.
  Two later rows incorrectly attempt links.

Each control exits 101. The [restored implementation](after.txt) passes
five focused tests and four existing tests. Captured code was never run.
