# RE-008 #3928: staking jump tables and literals follow the owner of the function that uses them

- Component: `staking` (both directions). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (registry state and the one consumer each RE-001 `.rodata` packet recorded). No byte,
  window-count or gate change: the 65 data windows stay registered with the same bytes; only their `component` moves.

## Question

The RE-001 `.rodata` packets gave each jump table and string literal the component of its one consumer function as
the code registry had it at registration. b7c336cb98 (action-wire lead, #3912) later moved 172 action payload field
visitors from staking to action-wire, and the PendingWithdrawals MessagePack readers 0x1b9b820 and 0x4936050 are
registered as staking (settled own-type, RE-008-i3928-staking-type-owner-chains-115) while their tables still said
foundation. Which tables disagree with their consumer, with staking on one side?

## Result

[owners.py](owners.py) is the [risk tool](../RE-007-i3916-risk-table-owners/README.md) (itself the orderbook tool) with
the filter changed from risk to staking. It found 65 rows ([offline.log](offline.log), [moves.tsv](moves.tsv)):

| Was | Now | Windows | Bytes | Consumers |
| --- | --- | ---: | ---: | --- |
| `staking` | `action-wire` | 61 (50 rust-dispatch, 3 rust-switch, 7 rust-literal, 1 decoder-literal) | 8,601 | action payload field visitors moved by b7c336cb98 (moves.tsv) |
| `foundation` | `staking` | 4 (2 rust-dispatch, 2 rust-literal) | 3,792 | PendingWithdrawals any_inner readers 0x1b9b820, 0x4936050 |

`--write` moved each row to the shard of the new owner (`fp-<component>-<kind>.json`), set the same owner in that
packet's `records.json` section, and rebound the `research/data-windows.json` evidence pin and the packet
`MANIFEST.sha256`. After the move the scan finds no mismatch, and overlaps.py (box tool) reports 0 overlaps.

Not checked here: data windows without a recorded consumer (vtables, constant pools, type-name tables). Their readers
need a reference scan.

## Replay

```
python3 research/work-items/RE-008-i3928-staking-table-owners/owners.py
python3 tools/run_tests.py --only tests/test_staking_table_owners_115.py
```

Without `--write` the script prints remaining mismatches (none) and checks that every moves.tsv row sits in the shard,
component and evidence record that moves.tsv names, and that its consumer is registered with that owner.
