# RE-009 #3910 · Identity ledger of the storage functions

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Claim: observation. No window and no gate changes.

## Result

[ledger.tsv](ledger.tsv) has one row per first-party `storage` function in the registry:

| Pillar | Result |
| --- | --- |
| Functions | 145, 115,773 bytes; each is one complete FDE |
| Code | 143 registered bodies equal #115 in every byte; 0x2ddea30 and 0x5828a30 are equal once placed (raw-equal wave 6) |
| Unwind | 145 records called equal by an unwind packet; each digest is recomputed here from #115 |
| Direct branches out | 573, each to an FDE start or the PLT |
| Data references | 423, of which 414 are inside a registered data window |

## What stays open

- **The denominator is 145, not 147.** The registry, the function inventory and `research/progress.json` give the same 145
  functions ([scope reconciliation](../RE-009-node115-storage-4of4-dec24-scope-reconciliation/)). 0x3d48680 is now
  registered under `evm` and 0x5a2ee00 under `consensus`; that these two explain the difference is an inference.
- **It is a lower bound.** 0x51eb190 (1,625 bytes) is registered nowhere and in neither inventory. If it is storage, the
  total is 146 and one function is not matched.
- **Four addresses have no data window** ([unregistered.txt](unregistered.txt)): 0x6408c50, 0x6479df0, 0x648c7d0 and
  0x64b1038. Each table holds only pointers, and `compare_data` of `tools/byte_progress.py` rejects a window without
  other bytes. They are not claimed equal here.
- The ledger checks where a direct branch goes, not that the function there is the right one. Indirect calls are not
  followed. "Unwind equal" is the verdict of the packet in the row, bound to #115 by its digest.

The table is a snapshot. `--live` recomputes it and fails if the registry has moved on.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger
    python3 -B $p/ledger.py          # extents and unwind digests of the committed table against #115
    python3 -B $p/ledger.py --live   # the whole table again from the registry
    python3 -m unittest tests/test_storage_4of4_dec24_identity_ledger_115.py

[offline.log](offline.log) is the output of the second command.
