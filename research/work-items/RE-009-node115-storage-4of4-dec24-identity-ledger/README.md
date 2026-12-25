# RE-009 #3910 · Identity ledger of the storage functions

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Claim: observation. No window and no gate changes.

## Result

[ledger.tsv](ledger.tsv) has one row per first-party `storage` function in the registry:

| Pillar | Result |
| --- | --- |
| Functions | 142, 114,795 bytes; each is one complete FDE |
| Code | all 142 registered bodies equal #115 in every byte; the last was 0x2ddea30, placed by [route-release](../RE-009-i3910-storage-dec24-route-release/README.md) |
| Unwind | 142 records called equal by an unwind packet; each digest is recomputed here from #115 |
| Direct branches out | 570, each to an FDE start or the PLT |
| Data references | 402, of which 393 are inside a registered data window |

## What stays open

- **The denominator is 142.** The registry and the [function inventory](../RE-009-i3910-storage-function-inventory/README.md) agree on it. Until
  2026-12-25 this table had 145 rows. 0x25eaba0, 0x3d525a0 and 0x57d0ec0 (326 bytes each) left it: they are the `Debug` code of a MessagePack error type,
  and the registry now has them as `vendored-crates` ([db-markers](../RE-009-i3910-db-markers/README.md)). The
  [scope reconciliation](../RE-009-node115-storage-4of4-dec24-scope-reconciliation/) is older and still says 145.
- **`research/progress.json` still says 145** with the identity gate closed, after a merge of [another closure](../RE-009-node115-agy-storage-identity-closure/README.md)
  that pins the 145-row version of this table. Its `verify.py` fails against the inventory of 142. This packet does not change either.
- **It is a lower bound.** 0x51eb190 (1,625 bytes) is matched and registered under storage, but as `rust-alloc`, so it is
  not one of the 142. It is `BTreeMap::Entry::or_insert_with` with a storage closure inside, as 0x3704210, 0x3704880,
  0x3704e80, 0x51eb7f0 and 0x51ebd90 are, which count as storage. One rule for all six would give 143 or 137.
- **Four addresses have no data window** ([unregistered.txt](unregistered.txt)): 0x6408c50, 0x6479df0, 0x648c7d0 and
  0x64b1038. Each table holds only pointers, and `compare_data` of `tools/byte_progress.py` rejects a window without
  other bytes. [pointer-tables](../RE-009-node115-storage-4of4-dec24-pointer-tables/README.md) rebuilds all four: every entry
  names what it names in #115.
- The ledger checks where a direct branch goes, not that the function there is the right one. Indirect calls are not
  followed. "Unwind equal" is the verdict of the packet in the row, bound to #115 by its digest.

The table is a snapshot. `--live` recomputes it and fails if the registry has moved on.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger
    python3 -B $p/ledger.py          # extents and unwind digests of the committed table against #115
    python3 -B $p/ledger.py --live   # the whole table again from the registry
    python3 -m unittest tests/test_storage_4of4_dec24_identity_ledger_115.py

[offline.log](offline.log) is the output of the second command.
