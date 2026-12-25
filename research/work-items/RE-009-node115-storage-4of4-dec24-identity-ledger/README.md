# RE-009 #3910 · Identity ledger of the storage functions

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Claim: observation. No window and no gate changes.

## Result

[ledger.tsv](ledger.tsv) has one row per first-party `storage` function in the registry:

| Pillar | Result |
| --- | --- |
| Functions | 130, 111,507 bytes; each is one complete FDE |
| Code | all 130 registered bodies equal #115 in every byte; the last was 0x2ddea30, placed by [route-release](../RE-009-i3910-storage-dec24-route-release/README.md) |
| Unwind | 130 records called equal by an unwind packet; each digest is recomputed here from #115 |
| Direct branches out | 552, each to an FDE start or the PLT |
| Data references | 386, of which 377 are inside a registered data window |

## What stays open

- **The denominator is 130, the first-party storage functions of the registry on 2026-12-25.** This table had 145 rows that morning. Two decisions of
  others took 15 away, all still raw-equal under their new owner:
  - 0x25eaba0, 0x3d525a0 and 0x57d0ec0 are the `Debug` code of a MessagePack error type and count as `vendored-crates`
    ([db-markers](../RE-009-i3910-db-markers/README.md));
  - 0x15024a0, 0x15028f0, 0x1505a50 and 0x1535fd0 went to foundation, 0x14ceaa0, 0x14ceac0 and their six copies to abci
    ([disputed-owners](../RE-009-i3910-disputed-owners/README.md)). That packet leaves the owner of 0x2ddea30 open.
- **Other counts have not followed.** The [function inventory](../RE-009-i3910-storage-function-inventory/README.md) says 142. `research/progress.json`, the
  [scope reconciliation](../RE-009-node115-storage-4of4-dec24-scope-reconciliation/) and the [closure](../RE-009-node115-agy-storage-identity-closure/README.md)
  on which the closed identity gate rests say 145; the closure's `verify.py` fails on this registry. This packet changes none of them.
- **It is a lower bound.** 0x51eb190 (1,625 bytes) is matched and registered under storage, but as `rust-alloc`, so it is
  not one of the 130. It is `BTreeMap::Entry::or_insert_with` with a storage closure inside, as 0x3704210, 0x3704880,
  0x3704e80, 0x51eb7f0 and 0x51ebd90 are, which count as storage. One rule for all six would give 131 or 125.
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
