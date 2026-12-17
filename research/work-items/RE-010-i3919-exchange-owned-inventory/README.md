# RE-010 #3919 · Which node #115 functions belong to exchange?

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Partial: 39 functions and 295 candidates are undecided, so `total_function_windows` stays null and
the identity gate stays false.

## Result

| State | Functions | Bytes | Already compared |
| --- | ---: | ---: | ---: |
| owned, own source Location | 35 | 390,091 | 0 |
| owned, reviewed first-party window | 451 | 395,280 | 451 |
| **owned, total** | **486** | **785,371** | **451 (395,280 B)** |
| open, only a source line that is inlined in many functions | 29 | 104,121 | 0 |
| open, also has Locations of a component that depends on exchange | 10 | 91,117 | 0 |

[inventory.tsv](inventory.tsv) lists all 525 rows. 486 functions is a lower bound for the component.
[candidates.tsv](candidates.tsv) lists 295 more uncompared functions (448,288 B) whose every direct caller is owned.
They are leads, not members: 139 carry no Location, 95 carry only library ones and 61 name other components.

## Rule

1. A function whose panic Locations name `l1/src/exchange/` is owned, unless rule 2 or 3 applies.
2. It stays open when it also names a component that depends on exchange in `research/components.json`
   (abci, action-dispatch, consensus, node-runtime, staking, vaults). Exchange code can be inlined there. The
   dependency list is a planning map, so this is an inference.
3. Exchange code is compiled three times. A source line present in more than three functions is therefore an inlined
   helper, and a function that has no other exchange line stays open. Five lines qualify: `exchange.rs:607`,
   `impl_abstraction.rs:279` and `impl_outcome.rs:355` (16 functions each), `impl_trading.rs:401` and
   `stake_requirement.rs:5` (6 each). All ten functions open under rule 2 have only `exchange.rs:607`.
4. A reviewed first-party exchange window is owned. Dependency-tagged windows are not.

Callers are taken from direct calls, jumps, address loads and GOT slots. Functions that a data pointer reaches are
left out of the candidates, because their callers are not all visible. Address order is not used.

## Corrected owners

Four windows named another component while their only evidence of a source file is exchange. Three of them
(`0x2c58c70`, `0x560fa10`, `0x560ff80`) were moved to exchange independently in `bbb4b1cf3f` by
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md). That packet left `0x2c71250` as a
lead because it also cites `qtys/mod.rs`, which belongs to assets. Assets is below exchange, so under rule 2 this
packet moves `0x2c71250` to exchange. Ids stay, because other packets cite them. No bytes are added to the node total.

| Window | Bytes | Was | Exchange Location |
| --- | ---: | --- | --- |
| `0x2c58c70` | 1,761 | staking | `stake_requirement.rs:64` |
| `0x2c71250` | 3,157 | action-dispatch | `end_block.rs:194` (plus `qtys/mod.rs:835`) |
| `0x560fa10` | 1,381 | action-dispatch | `impl_user.rs:195` |
| `0x560ff80` | 1,405 | action-dispatch | `impl_user.rs:195` |

`0x2c77640`, the third function with `impl_user.rs:195`, was already registered to exchange.

## Other observations

- The [earlier inventory](../RE-010-node115-exchange-mapped-inventory/README.md) counts 792 functions. Of the 151
  it includes only by address order, 123 have no exchange evidence here, 22 are candidates and 6 are reviewed.
  Of the 146 it includes only because a source crate cites them, the counts are 127, 16 and 3. Its 792 must not be
  used as the size of the component.
- `end_block.rs:194` is in `0x2c71250` (3,157 B, compared) and in `0x5601e50` and `0x5605ee0` (16,518 and 16,136 B,
  uncompared). I infer that the last two contain the block-end caller inlined.

## Reproduce

```sh
python3 research/work-items/RE-010-i3919-exchange-owned-inventory/inventory.py --check
python3 tools/run_tests.py --only tests/test_exchange_owned_inventory_115.py
```

Needs Capstone 5.0.7. Without `--check` the script rewrites both tables from the live registry. Output is in
[offline.log](offline.log).

## Next

Decide the 29 shared-line functions first: 12 action handlers near `0x2c2cf50..0x2c3cb7b`, 6 trading bodies
(`impl_trading.rs:401`), 7 outcome bodies, 3 callers of the block end and `0x4fcb590`.
