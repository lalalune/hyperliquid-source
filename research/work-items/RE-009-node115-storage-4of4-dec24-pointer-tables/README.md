# RE-009 #3910 · Four pointer-only tables named by storage functions

- Component: `storage`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No byte or data window is registered and no gate changes.

## Question

The [identity ledger](../RE-009-node115-storage-4of4-dec24-identity-ledger/README.md) found four addresses that storage
functions name and that no data window covers. Each is a table of pointers in `.data.rel.ro`. Do our builds make the same
tables?

## Result

Yes. The table that each compiled function loads has entries that name the same things, in the same order, as in #115
([records.json](records.json)).

| Table | Entries | Content | Window | Harness |
| --- | ---: | --- | --- | --- |
| `0x6408c50` | 3 | `Exchange`, `Rpc`, `EvmState` | `0x1696b90` | `db-shard-guards` of data wave 2 |
| `0x6479df0` | 29 | two-letter key prefixes, `cA` to `Es` | `0x3d4c7c0` | `shard-router` of RE-009-i3910-small-data-items |
| `0x64b1038` | 29 | the same prefixes, second copy | `0x57c58d0` | same |
| `0x648c7d0` | 5 | static vtable of `bytes`: clone, to_vec, to_mut, is_unique, drop | `0x38dc850` | `frames` of unwind wave 2 |

A text entry is equal when `.rodata` of #115 holds the compiled text at the address that the entry's `.rela.dyn` addend
gives. A function entry is equal when that address starts an FDE of the same size with the same code outside relocation
fields.

## Why there is no data window

The file holds only zeros at these addresses; the loader writes the pointers. `compare_data` of
`tools/byte_progress.py` refuses a window without other bytes, because the comparison would be of zeros with zeros. That rule
is right and is not changed. So the ledger keeps listing the four addresses as unregistered; this packet is their evidence.

Data wave 2 says that the table at 0x6408c50 "is not equal in this build". It is equal. Its checker leaves out every item
without plain bytes, and that was mistaken for a difference.

## Limits

- Where a table ends is taken from the compiled side. In #115 the entry after the last one is not looked at.
- The text of an entry is compared over the compiled length. The lengths in #115 are in the code (2 for the prefixes) or in
  a table of `.rodata`, which this packet does not compare.
- The code of the five functions of `bytes` is compared outside their own relocation fields only.
- The names of the prefixes' enum and of the three-variant enum are inferred by the source packets.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-pointer-tables
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # three harnesses twice, side by side, about 30 seconds
    python3 -m unittest tests/test_storage_4of4_dec24_pointer_tables_115.py

[offline.log](offline.log) is the output of the second command.
