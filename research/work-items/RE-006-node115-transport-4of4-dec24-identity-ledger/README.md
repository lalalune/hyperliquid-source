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
| Functions | 238, 148,917 bytes; each is one complete FDE |
| Code | all 238 registered bodies equal #115 in every byte; the last five were filled by commit d11e877685 |
| Unwind | 238 of 238 records called equal by an unwind packet, digest recomputed here from #115 |
| Direct branches out | 907, each to an FDE start or the PLT |
| Data references | 909, of which 907 are inside a registered data window; **1 address has none** |

## What stays open

- **How the code is equal.** Most bodies were filled by
  [transport-relocations-final](../RE-012-i3911-transport-relocations-final/README.md), which read 1,633 fields from #115 and
  predicted 93. "Equal in every byte" is therefore not the same as "placed without reading" here. The raw-equal waves and
  read-fields waves [1](../RE-006-node115-transport-4of4-dec24-read-fields-wave1/README.md) and
  [2](../RE-006-node115-transport-4of4-dec24-read-fields-wave2/README.md) are the blind part. **295 fields are still only read**; the last two also
  have 46 fields where the blind value was wrong.
- **How a body was built.** The ledger compares bytes, not builds. 16 of the 238 bodies come from an edited library, an added
  compiler pass or a library release that #115 contradicts; [the identity closure](../RE-012-i3911-transport-identity-closure/README.md) names them.
- **Data.** [unregistered.txt](unregistered.txt) lists 0x64c6ef8, the vtable of tokio's parker. It holds only pointers, so no data
  window can cover it; [data wave 8](../RE-006-node115-transport-4of4-dec24-data-wave8/README.md) rebuilds it and compares its entries.
- **Denominator.** 238 is also the count of the [list decided from the binary](../RE-012-i3911-transport-binary-inventory/README.md) and of
  `research/progress.json`. This table had 246 rows until the owner moves of commit bc4b651261 (2026-12-25): ten file reader and writer
  closures left transport (0x15041b0, 0x1504280, 0x1505980, 0x17409d0, 0x26a4020, 0x26a40c0, 0x26a4140, 0x422eac0, 0x422ecc0, 0x50df4c0),
  and 0x2b698f0 and 0x480c6f0, whose tag and owner were wrong, joined it.
- The ledger checks where a direct branch goes, not that the function there is the right one. Indirect calls are not
  followed.

The table is a snapshot. `--live` recomputes it and fails if the registry has moved on.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger
    python3 -B $p/ledger.py          # extents and unwind digests of the committed table against #115
    python3 -B $p/ledger.py --live   # the whole table again from the registry
    python3 -m unittest tests/test_transport_4of4_dec24_identity_ledger_115.py

[offline.log](offline.log) is the output of the second command.
