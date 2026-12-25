# RE-006 #3911 · Identity ledger of the transport functions

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Claim: observation. No window and no gate changes.

## Result

[ledger.tsv](ledger.tsv) has one row per first-party `transport` function in the registry. The method and the meaning of
the columns are those of `RE-009-node115-storage-4of4-dec24-identity-ledger`, whose `ledger.py` this packet runs.

| Pillar | Result |
| --- | --- |
| Functions | 245, 149,916 bytes; each is one complete FDE |
| Code | 85 registered bodies equal #115 in every byte; 106 more are equal once placed (raw-equal waves 1 to 9); **54 open** |
| Unwind | 238 records called equal by an unwind packet, digest recomputed here from #115; **7 without such a row** |
| Direct branches out | 940, each to an FDE start or the PLT |
| Data references | 915, of which 893 are inside a registered data window; **17 addresses have none** |

## What stays open

- **Code.** The 54 rows with `open` match only with their relocation fields masked.
- **Unwind.** 0x2d4e520, 0x476f4a0, 0x476f710, 0x476f920 and 0x476fb90 have no equal record. 0x477dea0 and 0x4784130 are
  called equal in the README of their own packets, but in no table, so they are not counted.
- **Data.** [unregistered.txt](unregistered.txt) lists the 17 addresses. No harness built so far gives them.
- The denominator is not open: registry, function inventory and `research/progress.json` give the same 245 functions
  ([scope reconciliation](../RE-006-node115-transport-4of4-dec24-scope-reconciliation/)).
- The ledger checks where a direct branch goes, not that the function there is the right one. Indirect calls are not
  followed.

The table is a snapshot. `--live` recomputes it and fails if the registry has moved on.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger
    python3 -B $p/ledger.py          # extents and unwind digests of the committed table against #115
    python3 -B $p/ledger.py --live   # the whole table again from the registry
    python3 -m unittest tests/test_transport_4of4_dec24_identity_ledger_115.py

[offline.log](offline.log) is the output of the second command.
