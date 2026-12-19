# RE-012: transport function inventory for node 115 (issue 3911)

- Component: `transport`. The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is not read or run by this packet;
  it combines two committed products that were derived from it.
- Question: how many functions make up `transport`, so that `total_function_windows` in `research/progress.json`
  is a count with a list behind it?
- Claim status: the list is an observation of the registry and the owner table at the commit in [offline.log](offline.log).
  The 19 lead rows are inferences of the owner table and are provisional.

## Rule

[inventory.py](inventory.py) takes:

1. every registered node115 window (`research/byte-windows/*.json` and `research/byte-windows.json`) with component
   `transport` and no `dependency` tag. Its state comes from `research/catalogue/byte-coverage.json`: raw-equal,
   equal outside relocation fields, or extent mismatch (the rebuild has the wrong size; no byte credit). A window
   registered after the committed catalogue was generated is listed as such;
2. every row of the owner table (`research/work-items/RE-001-node115-function-owners/owners.tsv.gz`) whose owner is
   `component:transport` and whose extent no registered window covers. Rows with class `proved` (own panic Location or
   own type) are `uncompared-proved`; the others are `uncompared-lead`.

Owner-table rows that a window of another component (or a dependency-tagged transport window) already covers are not
counted; they are listed in [excluded.tsv](excluded.tsv) with the registered owner. The registered owner wins.

## Result ([summary.tsv](summary.tsv), [inventory.tsv](inventory.tsv))

| State | Functions | Bytes |
| --- | ---: | ---: |
| Compared, raw-equal | 92 | 48,430 |
| Compared, equal outside relocation fields | 147 | 85,605 |
| Registered after the catalogue (`0x5a2ff40`, an exact copy) | 1 | 365 |
| Extent mismatch | 5 | 17,796 |
| Uncompared, owner proved | 3 | 6,634 |
| Uncompared, owner lead | 19 | 25,076 |
| **Total** | **267** | **183,906** |

37 owner-table rows (55,928 B) are registered under another component or as dependency code and are excluded.

The five extent mismatches are `0x5ab4390`, `0x2b788e0`, `0x5ab2e60`, `0x5ab2680` and `0x4772530`. The proved
uncompared functions are `0x5649680` (`net_utils/src/rw_lock.rs:110`), `0x5a35480` (`net_utils/src/channel.rs:117`)
and `0x3f95240` (`GossipPriorityGasAuctionChange`, reviewed type owner).

## Limits

- The owner table assigns only functions with some evidence. A transport function whose owner is `unknown` there is
  missing from this list, so 267 is not proven to be closed. Generic `net_utils` code instantiated with another
  crate's types is counted only when the registry or the owner table puts it here.
- 11 of the 19 leads rest on the rule "all first-party callers are transport". A
  [hold-out test](../RE-001-node115-fde-component-ownership/README.md) found that rule weak, so some leads will move to
  other components. Counting them keeps the denominator on the larger side.
- Counts move as windows land. Rerun `python3 inventory.py`; `--check` reports whether the committed files are current.

## Reproduce

```sh
git lfs pull
python3 research/work-items/RE-012-node115-transport-function-inventory/inventory.py --check
python3 tools/run_tests.py --only tests/test_transport_function_inventory_115.py
```
