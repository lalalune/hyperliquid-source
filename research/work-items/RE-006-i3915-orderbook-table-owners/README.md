# RE-006 #3915: jump tables follow the owner of the function that uses them

- Component: `orderbook` (moves to and from it). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (registry state, the consumer recorded by each RE-001 packet). No byte, window count or
  gate change: the 60 data windows stay registered with the same bytes; only their `component` / `dependency` move.

## Question

The four RE-001 `.rodata` packets
([rust-switch](../RE-001-node115-rust-switch-rodata/README.md),
[rust-dispatch](../RE-001-node115-rust-dispatch-rodata/README.md),
[rust-vendor-switch](../RE-001-node115-rust-vendor-switch-rodata/README.md),
[decoder-switch](../RE-001-node115-decoder-switch-rodata/README.md)) registered each jump table with the component of
its one consumer function, as the code registry had it at the time. Code windows moved later. Which tables now carry
an owner that differs from their consumer's, with orderbook on either side?

## Result

[owners.py](owners.py) joins each table row (by `evidence` and address) with the `consumer` in that packet's
`records.json` and with the code window that starts at the consumer. 60 tables differed (57 at the first write,
3 more after another session moved three `Deserialize for Oid` bodies to orderbook)
([offline.log](offline.log), [moves.tsv](moves.tsv)):

| Was | Now | Tables | Consumers |
| --- | --- | ---: | --- |
| `orderbook` | `action-wire` | 10 | `TrailingStopOrderAction` field and struct visitors 0x288c380 to 0x5176ba0, registered under action-wire |
| `foundation` / `vendored-crates` | `orderbook` | 47 | derived decoders of orderbook types, moved to orderbook on 2026-12-19 (`RE-001-node115-function-owners/orderbook-lead-moves.log`) |
| `action-wire` | `orderbook` | 3 | `Deserialize for Oid` 0x21d2400, 0x3b2ce60, 0x579e240 |

`--write` moved each row to the shard the generator itself picks for the new owner (`fp-<component>-<kind>.json`),
set the same owner in that packet's `records.json` section, and rebound the `research/data-windows.json` evidence pin
and the packet `MANIFEST.sha256`. A replay of each RE-001 generator derives its owner from the registry, so it now
agrees.

Not checked here: the 171 other tables whose owner differs from their consumer's with orderbook on neither side
(228 in all at 66a1c3c363, label-based count). The rule is the same; owners.py can be widened per component.

## Replay

```
python3 research/work-items/RE-006-i3915-orderbook-table-owners/owners.py
python3 tools/run_tests.py --only test_orderbook_table_owners_115.py
```

Without `--write` the script prints the remaining mismatches (0 after the move) and checks that each `moves.tsv` row
sits in its new shard with the new owner, that `records.json` agrees, and reports how many consumers' code windows still have that owner (a later code move
is reported, not a test failure; rerun `--write` then).
