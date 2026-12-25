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
| Functions | 246, 149,919 bytes; each is one complete FDE |
| Code | 241 registered bodies equal #115 in every byte; 0x4773ef0 and 0x50df4c0 are equal once placed (raw-equal waves 9 and 7); **3 open** |
| Unwind | 246 of 246 records called equal by an unwind packet, digest recomputed here from #115 |
| Direct branches out | 940, each to an FDE start or the PLT |
| Data references | 915, of which 913 are inside a registered data window; **1 address has none** |

## What stays open

- **Code.** 0x1505980 and 0x17409d0 are registered with the closure of a reader, which is the wrong source. The `savep`
  closure of [wave 9](../RE-006-node115-transport-4of4-dec24-raw-equal-wave9/README.md) is the right one: in both windows each of the
  12 fields reaches the address that it reaches in 0x4773ef0, or a function with the same code. Which copy of the four
  library functions is meant can only be read from #115, so they are not placed here. 0x4784130 has one
  field whose value its registered source does not give, the caller Location at +528. The source in
  [rate-buckets-call-once](../RE-006-node115-transport-4of4-dec24-rate-buckets-call-once/README.md) gives it.
- **For the shard owners.** All five windows that are not `raw` have a source now: wave 9 for 0x4773ef0, 0x1505980 and
  0x17409d0, wave 7 for 0x50df4c0, rate-buckets-call-once for 0x4784130. With these the engine of transport-relocations-final
  should have no refuted or contradicted field left to skip; it has not been run on them.
- **How the code is equal.** Of the 241 bodies most were filled by
  [transport-relocations-final](../RE-012-i3911-transport-relocations-final/README.md), which read 1,633 fields from #115 and
  predicted 93. "Equal in every byte" is therefore not the same as "placed without reading" here. The raw-equal waves of
  this series are the blind part.
- **Owners.** 0x1505980 and 0x17409d0 are called only by foundation windows, 0x50df4c0 only by state writers of other
  components. They are transport as copies of a transport function. If they moved, the 246 would become smaller.
- **Data.** [unregistered.txt](unregistered.txt) lists 0x64c6ef8, the vtable of tokio's parker. It holds only pointers, so no data
  window can cover it; [data wave 8](../RE-006-node115-transport-4of4-dec24-data-wave8/README.md) rebuilds it and compares its entries.
- **Denominator.** This ledger lists the 246 functions registered to transport without a library tag. The
  [list decided from the binary](../RE-012-i3911-transport-binary-inventory/README.md) replaced the older count of 245 in
  `research/progress.json` and has 248. The difference is two rows whose registry owner or tag it proposes to correct:
  0x2b698f0 (raw-equal, tagged `vendored-crates`) and 0x480c6f0 (foundation, equal outside relocation fields). Its third
  addition, 0x4783530, is registered now
  ([rate-exempt-closure](../RE-006-node115-transport-4of4-dec24-rate-exempt-closure/README.md)).
- The ledger checks where a direct branch goes, not that the function there is the right one. Indirect calls are not
  followed.

The table is a snapshot. `--live` recomputes it and fails if the registry has moved on.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger
    python3 -B $p/ledger.py          # extents and unwind digests of the committed table against #115
    python3 -B $p/ledger.py --live   # the whole table again from the registry
    python3 -m unittest tests/test_transport_4of4_dec24_identity_ledger_115.py

[offline.log](offline.log) is the output of the second command.
