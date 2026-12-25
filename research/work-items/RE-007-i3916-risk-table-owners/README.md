# RE-007 #3916: risk jump tables follow the owner of the function that uses them

- Component: `risk` (moves away from it). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (registry state and the consumer each RE-001 `.rodata` packet recorded). No byte, window
  count or gate change: the 18 data windows stay registered with the same bytes; only their `component` moves.

## Question

The RE-001 `.rodata` packets gave each jump table the component of its one consumer function as the code registry had it
when they were registered. Since then code windows were moved out of risk after caller and string checks
(`RE-001-node115-function-owners/risk_moves.py`, `moved-windows.tsv`, and moves by other lanes). Which tables and literals still say
`risk` although their consumer does not, or the reverse?

## Result

[owners.py](owners.py) is the [orderbook tool](../RE-006-i3915-orderbook-table-owners/README.md) with the filter changed
from orderbook to risk and the two RE-001 literal packets (`rust-literal`, `decoder-literal`) added. It found 15 tables
and 3 string literals, all moving away from risk ([offline.log](offline.log), [moves.tsv](moves.tsv)):

| Was | Now | Tables | Consumers |
| --- | --- | ---: | --- |
| `risk` | `action-wire` | 10 | field-set visitors 0x2744d70 0x2744f70 0x2745170 0x2745230 0x3bd6550 0x3bd6750 0x3bd6950 0x3bd6a10 0x5354620 0x5354820 |
| `risk` | `exchange` | 5 | outcome-tracker visitors 0x3bde060 0x3bde300 and decoders 0x1910830 0x3098940 0x4b3ae10 |
| `risk` | `exchange` | 3 literals | 0x23cc620, 0x3c05340 (Outcome newtype de), 0x537e7f0 |

`--write` moved each row to the shard of the new owner (`fp-<component>-<kind>.json`), set the same owner in that packet's
`records.json` section and rebound the `research/data-windows.json` evidence pin and the packet `MANIFEST.sha256`.
No table moves toward risk: no consumer now registered as risk has a table under another owner.

The 25 `Expected` vtables of exchange-owned outcome types in [m-risk-b](../RE-007-node115-m-risk-b/README.md)
(type-based, no single consumer) moved to `exchange` by the reviewed type owner; see that README.

Not checked here: data windows of other kinds (vtables, constant pools, the RE-007 m-risk-b type-name tables) whose readers moved. They carry no
recorded consumer, so they need a reference scan.

## Replay

```
python3 research/work-items/RE-007-i3916-risk-table-owners/owners.py
python3 tools/run_tests.py --only test_risk_table_owners_115.py
```

Without `--write` the script prints the remaining mismatches (0 after the move) and checks that each `moves.tsv` row sits
in its new shard with the new owner and that `records.json` agrees.
