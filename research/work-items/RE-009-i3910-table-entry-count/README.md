# RE-009 #3910 · What fills a vacant row-tracker entry?

Storage, Linux x86-64 node #115, ELF virtual addresses. Target `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Five complete functions, 7,577 bytes. No gate change.

| Function | Bytes | Key | Called from |
| --- | --- | --- | --- |
| 0x3704210..0x3704873 | 1635 | address and slot | 0x3d49419 in the LtHash slot store 0x3d49270 |
| 0x3704880..0x3704e73 | 1523 | 32 bytes | 0x3d48c8e in the LtHash code store 0x3d48af0 |
| 0x3704e80..0x3705487 | 1543 | 20 bytes | 0x3d49c0d in the LtHash account store 0x3d49a60 |
| 0x51eb7f0..0x51ebd8e | 1438 | 32 bytes | 0x57c52b0 in 0x57c5120 |
| 0x51ebd90..0x51ec32e | 1438 | 32 bytes | 0x57c4b9b in 0x57c49f0 |

## Observations

* Each function is `BTreeMap::Entry::or_insert_with`. An occupied entry returns its value slot. A
  vacant one runs the closure and inserts its result (new root of one entry when the map is empty,
  otherwise the insertion helper).
* The closure takes the time, opens a raw RocksDB iterator with default read options and seeks to the
  full row key (table prefix, key bytes, empty suffix). It then builds the key prefix again and steps
  while the iterator is valid and the row key starts with that prefix.
* A row suffix that is empty counts as a value. Other suffixes are ignored but still counted. The
  counter saturates.
* The table kind byte at table+0x20 selects the result. Kinds 1, 3 and 4 stop at the first value.
  Kinds 21 to 28 store the empty state. All others store first, last and the row count.
* After more than 5,000 rows the closure forces the startup cell 0x64f01c0 (Once state at +24) and
  computes the elapsed time. Neither result is used here. This looks like a slow-scan warning whose
  output is compiled out, which is an inference.
* The state has three tags: 0 empty, 1 first, 2 first, last and count.

## Implementation and comparison

[table.rs](table.rs) is the upstream crate (key codecs, table kinds, startup cell) and
[count.rs](count.rs) the closure. Names of types and methods are inferred. The kind ordinals follow
`src/node115-db/src/db_hub.rs`.

[build.sh](build.sh) compiles both with the locked rocksdb 0.21.0 and tikv-jemallocator 0.6.0 of
[RE-009-node115-db-table-delete](../RE-009-node115-db-table-delete/). The same source is built twice.
In the `hub` build the full row key is a separate function, as at 0x57c4870. In the `evm` build it is
inline, as the target shows for the three LtHash tables.

[match.py](match.py) requires one matching instance per target function. All 6,709 bytes outside the
217 relocation fields are equal. 202 fields reach the start of the registered window named in the
script. The other 15 are the three references per function to the startup cell, which has no window.
[offline.log](offline.log) is the expected output of `--check`.

The source shape is constrained by these results:

* The startup cell must be forced through a function of the upstream crate. An acquire load inside
  the closure stops LLVM from forwarding the entry and changes the frame.
* `last` is assigned before `first`. The reverse (control `ctl_order`) gives another length.
* The seek key is a named local. As a temporary it shares a stack slot with the prefix.
* The slow threshold is 5,000. Control `ctl_threshold` uses 5,001 and differs in exactly one byte.

One flipped byte is rejected for every record.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22), Python 3 with pyelftools, offline cargo registry.

```sh
p=research/work-items/RE-009-i3910-table-entry-count
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/entry-count
python3 -B $p/match.py --check work/entry-count | cmp - $p/offline.log
python3 -B $p/match.py            # stored records only, no build
```

## Gaps

* The rocksdb location constant has line 109, column 51 as in the target, but its path string differs
  (registry path here, 64 bytes in the target). Contents of the bound constants, vtable and callees are
  covered only by their own packets.
* The two hub instances have identical code outside fields and both match the single source instance.
  What distinguishes their maps in the original is unknown.
* 0x51eb190 (1,625 bytes, caller 0x5828a30) is the same function for an eight-byte suffix. The model
  does not reproduce its suffix parser, and it is not claimed.
* The harness callers and the iterator user in count.rs only keep the instances separate. Joint linkage with
  the stores is open.
