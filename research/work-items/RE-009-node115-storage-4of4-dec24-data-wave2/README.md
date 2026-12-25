# RE-009 #3910 · Data named by storage functions, wave 2

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

9 items of `.rodata` and `.data.rel.ro`, 232 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)):

| Kind | Items | Bytes |
| --- | ---: | ---: |
| strings, format pieces and constants | 6 | 152 |
| pointer items | 3 | 80 |

They are registered in `research/data-windows/fp-storage-4of4-dec24-data-wave2.json`. No earlier data window covers any of them. The checker is
`data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`; its README has the method. Vendored crates are compiled
under the folder that #115 names in its panic locations, as in `RE-006-node115-transport-4of4-dec24-data-wave2`.

## Harnesses

Each root under [harness](harness) has the manifest of the packet it names, with the sources left there and every
crates.io dependency replaced by a crate in this repository. The lock files name no registry.

| Harness | Windows | Source packet |
| --- | --- | --- |
| `restore-mode-dispatch` | 0x44681e0 | `RE-009-node115-restore-mode-dispatch` |
| `evm-restore-preflight` | 0x38b3830 | `RE-009-node115-evm-restore-preflight` |
| `db-shard-guards` | 0x1696b90 | `RE-009-node115-db-shard-guards` |
| `checkpoint-savep` | 0x422f670 | `RE-009-node115-checkpoint-savep` |

## Attribution

The panic text of `ToString` (two copies) is tagged `rust-alloc`, the vtable of `core::fmt::Error` `rust-core` and that
of `anyhow::Error` `vendored-crates`. The other five items carry no dependency tag.

## Limits

- The name tables of the `Debug` formatters 0x44e5d80 and 0x5aa7780 stay open: they are offsets to strings, which the
  checker does not follow.
- 0x1696b90 also names a pointer table at 0x6408c50. The checker leaves out items that hold only pointers; the table is
  equal, see [pointer-tables](../RE-009-node115-storage-4of4-dec24-pointer-tables/README.md).
- Equal data does not complete any `4/4` pillar by itself.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-data-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 4 harnesses twice, about a minute
    python3 -m unittest tests/test_storage_4of4_dec24_data_wave2_115.py

[offline.log](offline.log) is the output of the second command.
