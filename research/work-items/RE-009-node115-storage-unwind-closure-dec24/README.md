# RE-009 #3910 · Unwind records of six storage windows

- Component: `storage`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux; libclang for the bindgen build script.
- Claim: observation. No code window is registered and no gate changes.

## Question

Six registered storage windows matched in code but had no compared unwind record. Do they equal #115?

## Result

All six are equal ([records.json](records.json), [results.tsv](results.tsv)); 8,084 code bytes, 496 FDE bytes, 462
exception table bytes. No padding difference.

| Window | Harness | Function |
| --- | --- | --- |
| 0x232ae70 | `archive-index-clone` | derived `Clone` of the archive index |
| 0x3704210, 0x3704880, 0x3704e80 | `table-entry`, evm probe | row tracker `or_insert_with` |
| 0x51eb7f0, 0x51ebd90 | `table-entry`, hub probe | the same; one compiled function has the code and record of both |

The checks and the ten corruption controls are those of
[RE-006-node115-transport-unwind-closure-dec24](../RE-006-node115-transport-unwind-closure-dec24/README.md) (its `closure.py`). All 74 relocated direct calls and
jumps go, in #115, to an FDE start or a PLT entry.

## Harnesses

`table-entry` compiles `table.rs` and `count.rs` of
[RE-009-i3910-table-entry-count](../RE-009-i3910-table-entry-count/README.md) unchanged, with that packet's flags, over
vendored rocksdb 0.21.0. `archive-index-clone` compiles `src/node115-db/archive-block/index.rs` with a smaller main than
[RE-009-node115-archive-index-clone](../RE-009-node115-archive-index-clone/README.md): it leaves out the route projection
and so its chrono dependency. Both lock files name no registry. librocksdb-sys is the bindings-only stand-in of that packet.

## Limits

`tools/unwind_registry.py` does not import this ledger and lists more storage windows without a verdict than these six;
they are not examined here. Relocation placement, callees and data are separate questions.

## Reproduce

    p=research/work-items/RE-009-node115-storage-unwind-closure-dec24
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both harnesses twice, about 70 s
    python3 -m unittest tests/test_storage_4of4_dec24_unwind_115.py
