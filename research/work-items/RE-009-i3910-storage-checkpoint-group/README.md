# RE-009 #3910 · The checkpoint writer and what it calls, as one linked group

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses. The harness is compiled only, never run.

Question: earlier packets matched the checkpoint functions one by one, with stand-ins for the functions they call. Does
one program with the reconstructed callees still give the code of #115, and does every call, text and source position
then name the same thing?

## Result

One build gives 29 functions (15,554 B) with the code of #115 outside relocation fields. Of their 568 fields 513 name
the same thing, 36 name writable statics (content not comparable) and 19 differ. 15 functions (6,426 B) have every
reference equal. `verify.py` compares with the rules of
[RE-009-i3910-storage-reference-check](../RE-009-i3910-storage-reference-check/README.md).

| Function | Bytes | Equal / fields | Before |
|---|---:|---:|---:|
| 0x1692ff0 `checkpoint_evm` | 560 | 18 / 21, 3 cells | 11 |
| 0x1692ca0 `checkpoint_shard` | 841 | 36 / 39, 3 cells | 33 in [reference-fixes](../RE-009-i3910-storage-reference-fixes/README.md) |
| 0x1698c00 `create_checkpoint` | 264 | 11 / 11 | 4 |
| 0x1696b10, 0x1696b90, 0x1692ab0, 0x1696db0 marker, marker path, directory, shard name | 810 | 39 / 39 | 36 |
| 0x1697060, 0x1696e00 rocksdb `Checkpoint::new`, `create_checkpoint` | 939 | 30 / 30 | |
| 0x16961b0 `OwnedDbDir::new` | 1,401 | 35 / 35 | 33 |
| 0x1696780 its `Arc` drop | 231 | 11 / 14, 3 cells | 10 |
| 0x5a007c0, 0x44699c0 home guards | 1,361 | 62 / 63, 1 cell | 60, 62 in reference-fixes |
| 0x16941e0, 0x16957a0 property map collector and drop | 1,738 | 27 / 27 | |
| 0x1505a50 `touch` | 281 | 8 / 8 | 5 |
| 0x15024a0, 0x15028f0, 0x1535fd0 file write, directory copy, shell runner | 2,823 | 95 / 106, 3 cells | 87 |
| 0x1500a60, 0x1500d20, 0x15020f0, 0x1500b90, 0x15026e0, 0x1502da0, 0x1502f90, 0x1560e30, 0x1561530, 0x1570bf0 other `base` functions | 4,305 | 141 / 175, 23 cells | |

"Before" is the count of the reference check; empty means it had no record. No window, credit or gate changes: all of
these functions were registered already.

## What the build shows (inferred from code and references)

- 0x1692ca0 is one chain, `self.dbs.get(&shard).unwrap().create_checkpoint(&path).unwrap()`; the three panic
  positions are `db/src/db_hub.rs` 62:41, 66:14 and 68:14. A failed checkpoint and a missing shard both panic.
- The empty marker file is written by `if let Err(err) = touch(path) { .. }` at `base/src/fu.rs:256:23`. The error is
  dropped, so a marker that cannot be written is not reported here, and the checkpoint counts as incomplete.
- The default core home reads the `String` at +0x18 of the static configuration, the one `tmp_path` reads.
- Both guards are one generic function (`db/src/db_home.rs:85:13`). 0x5a007c0 gets the stack layout of #115 only when
  the `Display` of the core home is in another module than the guard.
- 0x1692ff0 asks for the properties `rocksdb.cur-size-all-mem-tables`, `rocksdb.block-cache-usage` and
  `rocksdb.size-all-mem-tables` of every shard before it writes.

Names of types, fields and functions, and the split into modules, are guesses. So are the unit counts of the two small
crates (`base` 6, `db` 16): #115 has no such setting, but its crates are far larger. With 14 units for `db` 0x1692ca0
and 0x1692ff0 differ, with 18 `create_checkpoint` of rocksdb.

## Open

- 13 fields are `other`: calls to std and core (`fs::write`, `Command::spawn`, `Process::wait`, `is_contained_in`, a
  `Debug` formatter), to shlex, to the B-tree and to the mutex, whose code here is not that of #115, and two closures of
  0x1535fd0, 0x1536620 and 0x15366a0 (`spawn error`, `wait error`).
- 6 fields are `callees`: the anyhow constructor has the same code, one of its callees does not.
- 0x1501360 `word` has the code of #115 too, but is not recorded: the rules do not cover thread-local fields.

## Reproduce

```sh
python3 -B research/work-items/RE-009-i3910-storage-checkpoint-group/verify.py             # records against #115
python3 -B research/work-items/RE-009-i3910-storage-checkpoint-group/verify.py --controls  # build and source controls
```

The build is offline, `--locked`, with an empty `CARGO_HOME` and the crates vendored in this repository; rustc 1.95.0.
`harness/rocks-sys` has the committed RocksDB bindings without the C++ library, and the stand-in linker keeps the
objects without linking. Four source controls each break one function (0x1502f90, 0x1505a50, 0x15028f0, 0x1535fd0). A fifth
names another property of the same length: 0x1692ff0 keeps its code and only the reference check refuses it.
[offline.log](offline.log) has the run. Harness code is MIT.
