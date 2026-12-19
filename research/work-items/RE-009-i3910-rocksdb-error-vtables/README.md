# RE-009 node 115: rocksdb::Error behind anyhow, its tables and methods (issue 3910)

- Component: `storage`. All compared code is upstream (anyhow 1.0.86, rocksdb 0.21.0 `Error`, `core::error`
  defaults), instantiated for `rocksdb::Error`; the new windows carry a `dependency` tag and are not first-party credit.
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: a Rust 1.95.0 ThinLTO probe that converts a `rocksdb::Error` into an `anyhow::Error` emits six
  tables in `.data.rel.ro` (320 B, 29 pointer slots) and 23 functions (688 B). In #115 every table byte outside
  the pointer slots is equal, every slot points where the matching probe relocation points, and all 23 functions
  are equal outside their relocation fields (9 of them also raw-equal; 571 raw-equal bytes in all).
- Registered here: 2 of the 23 functions (9 B) that no window covered. The other 21 are already registered,
  4 of them by [RE-001-i3906-error-bytes-dispatch](../RE-001-i3906-error-bytes-dispatch/README.md) while this
  packet was in review (`0x1695d70`, `0x1695d80`, `0x1695d90`, `0x1698e20`).
- Data (2026-12-18): the six tables (0x6408a90..0x6408bd0, 320 B, contiguous) are registered as one
  `.data.rel.ro` data window, `node115-rocksdb-error-vtables-6408a90` in
  `research/data-windows/storage-rocksdb-error-vtables.json`, component `storage`, dependency
  `vendored-crates` (compiler vtables of upstream types; not first-party credit). One window, because the
  48-byte ErrorVTable is pointer slots only and a data window needs comparable bytes. All 320 file bytes are
  equal (the 29 slots are zero in both, as `R_X86_64_RELATIVE` words); the 88 non-slot bytes are size/align
  words and the null drop slot of the &T table, all equal. Slot addends are the #115 `.rela.dyn` values, recorded in `tables.json`: they are target
  values, checked by the walk to be the addresses it placed for the probe sections each slot names, not values
  produced by linking the probe.

## Method

`probe.rs` holds a jemalloc shim with the call shape of tikv-jemallocator (the `_rjem_*` symbols stay
undefined; the probe is linked with unresolved symbols ignored and never run) and a `convert` function that
turns a `rocksdb::Error` into an `anyhow::Error`. `objects.py` builds it from the vendored sources with
`-C save-temps` and reads the ELF objects.

`match.py` starts at the one 48-byte `.data.rel.ro` table that `From<rocksdb::Error> for anyhow::Error` reaches
in the probe and that sits at `0x6408ba0` in #115, then follows relocations: a table slot to its function, a
rip-relative data reference of a function to the next table. Every function is placed by the slot or reference
that reaches it, not by a byte search. A probe section reached at two addresses stops the walk.

| Table | Bytes | Pointer slots | Role |
| --- | ---: | ---: | --- |
| `0x6408ba0` | 48 | 6 | anyhow `ErrorVTable` for `rocksdb::Error` |
| `0x6408ad0` | 88 | 9 | `dyn Error` vtable of `rocksdb::Error` |
| `0x6408b48` | 88 | 9 | `dyn Error` vtable of `anyhow::ErrorImpl<rocksdb::Error>` |
| `0x6408ab0` | 32 | 2 | `dyn Display` table reached from slot +40 |
| `0x6408b28` | 32 | 2 | the same for `ErrorImpl` |
| `0x6408a90` | 32 | 1 | `&T as Debug` table |

New windows: `0x1696020` (`no_backtrace`, 3 B) and `0x169b460` (`ErrorImpl` Debug, 6 B). Shard
`research/byte-windows/storage-rocksdb-error-vtables.json`.

## Limits

- Small bodies such as `ret` occur many times in `.text`. They are placed here by the table slot that holds
  them, which is the evidence; the bytes alone would not place them.
- `type_id` bodies return a compiler TypeId. The isolated build has other values, so the Cargo graph of the
  node is not proven equal to the one of the probe.
- The data window counts the table bytes; which function each slot reaches rests on the walk in
  `comparison.json`, not on a link of the probe.
- Owner tags of the 21 windows already registered by other packets are not changed here.

## Reproduce

```sh
P=research/work-items/RE-009-i3910-rocksdb-error-vtables
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/match.py --verify
python3 tools/run_tests.py --only tests/test_node115_data_windows.py
python3 tools/run_tests.py --only tests/test_storage_rocksdb_error_vtables_3910_115.py
```

A rebuild needs the Rust 1.95.0 toolchain: `python3 $P/match.py --build DIR` for a new directory DIR, then
`python3 $P/match.py --objects DIR`. `python3 $P/match.py --tables DIR` writes `tables.bin`
(probe table sections in address order) and `tables.json`; `--data` registers the data window.
`offline.log` has the output of `--verify`, `--register`, `--tables` and `--data`.
