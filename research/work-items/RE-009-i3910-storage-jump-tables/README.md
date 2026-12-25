# RE-009 #3910 · Jump tables of storage code windows

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Claim (partial for the storage data): three `.rodata` jump-table sections, 244 B, are addressed only by registered
storage code windows, were not covered by any data window on main (checked 2026-12-24 with `overlaps.py`; [scan.py](scan.py) lists
every data reference of the 131 first-party storage windows that no data window covers), and equal the cells computed from the case offsets of the
compiled consumer. They are registered as 3 data windows in `research/data-windows/fp-storage-jump-tables.json`.
No code window and no gate change.

| Table | Cells | Bytes | Consumer | Consumer build |
|---|---:|---:|---|---|
| 0x47b390..0x47b3a4 | 5 | 20 | 0x16940b0 `BlockReaderError` Display::fmt (node115-fp-w6-storage-16940b0) | RE-009-i3910-storage-literals `--build-dbcgu` |
| 0x654650..0x654674 | 9 | 36 | 0x2f96fe0 `DbAccountInfo` field identifier visit_bytes (node115-storage-account-visitor-2f96fe0) | RE-009-i3910-account-visitor |
| 0x5d9214..0x5d92d0 | 47 | 188 | 0x1fba100 `FileSnapshotRequest` ContentDeserializer deserialize_any (alt-state-type-1fba100) | RE-008-alt-state-type-decoders misc-snapshot |

The 0x1fba100 consumer addresses its table with one `lea` to the start and three to later cells (0x5d926c, 0x5d92a8,
0x5d92bc); every inner `lea` of the #115 consumer addresses the same cell as in the object.

Method
------

[jt.py](jt.py) is the script of [RE-001-i3914-l1-shared-jump-table-data](../RE-001-i3914-l1-shared-jump-table-data/README.md)
with the component, issue, id prefix and shard name changed. It finds the consumer symbol in the object built by the
consumer recipe ([consumers.json](consumers.json)), takes each complete `.rodata` input section whose cells are all
`R_X86_64_PC32` relocations against that function, and reads the case offset of a cell as its addend minus the cell
offset. A table pairs when the cell count, every case offset and the `lea` offsets agree, and the consumer body must be
equal to the #115 bytes outside its relocation fields (0 differing bytes for all three). Cells are PC-relative to the
table, so [placed.bin](placed.bin) places the compiled case offsets at the #115 table and consumer addresses; the case
offsets themselves come from the compiled object. Owners are the registry components of the consumer windows (all
storage, no dependency tag); 0x1fba100 is `proved` storage in the RE-001 owners table (rule own-type) although its
caller chain runs through the info-api `NodeInfoRequest` decoder. If a consumer moves, its table should move with it.

Not covered here
----------------

- 0x5f2b14, the table of 0x26985d0 (stored EVM archive decoder): its compiled body comes from
  RE-009-node115-stored-archive-errors, whose build needs a native RocksDB library directory; not built here.
- 0x7d36d0 and 0x93c678, read by the two `RocksDbShard` Debug::fmt copies 0x44e5d80 and 0x5aa7780: relative lookup
  tables whose cells point at the `DbKind` name strings, not at code, so this method does not apply.

Reproduce
---------

```sh
P=research/work-items/RE-009-i3910-storage-jump-tables
bash research/work-items/RE-009-i3910-storage-literals/build.sh work/jt
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 bash research/work-items/RE-008-alt-state-type-decoders/build.sh misc work/jt/misc-snapshot --features snapshot
python3 -B $P/jt.py work/jt        # compare with the objects and check records.json, placed.bin and the shard
python3 -B $P/jt.py                # recorded check only (what the test runs)
python3 -B $P/scan.py              # uncovered data references of storage windows
python3 tools/run_tests.py --only tests/test_storage_jump_tables_3910_115.py
```
