# RE-009 #3910: blind relocation placement of the row tracker probe 0x51eb190

- Component: `storage`, `dependency: rust-alloc` (an instance of `BTreeMap::Entry::or_insert_with`).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.

## Result

All 1,625 bytes equal #115 after the 41 relocation fields are filled in ([records.json](records.json),
[placed.bin](placed.bin)). The window is `0xCC` in the image used for every lookup. The probe is that of
[the row-count packet](../RE-009-i3910-storage-dec24-row-count-u64/README.md), compiled here with `--cfg real_rocksdb`
against the vendored rocksdb 0.21.0 of `src/node115-db/vendor`. With the stand-in iterator 40 fields are placed too; the
missing one is the source position of the null check in `db_iterator.rs`, which only the published file has.

Method, checker and lookups are those of
[the two sibling windows](../RE-009-node115-storage-4of4-dec24-raw-equal-wave2/README.md) 0x51eb7f0 and 0x51ebd90.

## Limits

- 32 fields are placed by content and 1 by a witness. 8 use a near rule (4 `near`, 4 `near-ref`), a heuristic that was
  right for about four in five fields in the trial of the first wave. `near` picks the drops of the iterator (three calls)
  and of its read options, `near-ref` four data references (two source positions, two references of the `LazyLock` start).
  They are kept because the whole body came out equal.
- The harness static `STARTUP` stands for the cached argument cell at 0x64f01c0, which
  RE-001-node115-foundation-build-mode describes. That address is an input.
- The limits of the row-count packet apply, above all the placeholder for the second suffix decoder. No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-row-count-u64-placement
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice with an empty CARGO_HOME
    python3 -m unittest tests/test_storage_i3910_dec24_row_count_u64_115.py

[offline.log](offline.log) is the output of the second command.
