# RE-001: function list of component assets, decided from the binary (node #115)

- Component: assets (issue #3908). Question: which functions of node #115 belong to assets, whichever window the registry has for them, and how far is each from the bar of `RE-015-node115-constants-denominator` (window, unwind record, data objects, call targets)?
- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.
- Registry used for the comparison: main at `6090a6bd81`.
- This packet moves no window and changes no gate.

## Result

4,556 candidates have a written decision (`inventory.tsv`). 857 of them are owned, 900,038 bytes. 300 are undecided and are not counted, with or without a window.

| What the decision rests on | Functions | Bytes |
|---|---:|---:|
| a type of assets in a serde text | 214 | 610,234 |
| field names of one type | 123 | 75,710 |
| the text of a private quantity type, or the vtable of its visitor | 155 | 77,974 |
| the type name of a quantity or newtype | 130 | 20,999 |
| a run of perp_meta.rs, spot_meta.rs and qtys code, with their lines | 66 | 32,115 |
| **the same runs, by position only** | 32 | 20,436 |
| a serialize_field with a key of assets and the value inline | 49 | 13,089 |
| **only reached from the functions above** | 43 | 15,622 |
| a library generic with a closure of assets inside (convention) | 21 | 10,177 |
| RE-001-node115-open-lead-rulings | 16 | 20,646 |
| an equal copy of one of the functions above, or a hand decision | 8 | 3,036 |

The two bold rows are inferences, not proofs.

| Against the registry | Functions | Bytes | List |
|---|---:|---:|---|
| owned, exact or relocation-qualified window | 835 | 872,237 | `inventory.tsv` |
| owned, no window | 22 | 27,801 | `open.tsv` |
| owned, window that does not match | 0 | 0 | |
| owned, registered under another component | 205 | 165,679 | `moves.tsv` |
| registered under assets | 1,083 | 1,141,438 | |
| of these: another owner or library | 268 | 312,650 | `moves.tsv`; library rows with a dependency tag stay as they are |
| of these: undecided | 185 | 122,230 | `inventory.tsv` |
| undecided, no window | 115 | 223,575 | `open.tsv` |

Owned without a window: `0x22c08f0` `0x2343d20` `0x23446c0` `0x2348510` `0x234b000` `0x2357a10` `0x23646e0` `0x2379dc0` `0x30177a0` `0x37bf240` `0x3c41fd0` `0x3c42130` `0x3c42880` `0x3c47b60` `0x3d72dd0` `0x46c83b0` `0x4d7bc00` `0x5b70590` `0x5b753b0` `0x5b8f0e0` `0x5b96410` `0x5b96cd0`.
6 of them are not in the open-lead rulings: `0x30177a0` `0x3c41fd0` `0x3c42130` `0x3c42880` `0x46c83b0` `0x4d7bc00`.

Proposed moves out of assets, by destination: library 57, action-wire 39, exchange 95, fees 6, info-api 5, open 1, orderbook 2, risk 63.
Proposed moves into assets, by owner on main: abci 17, action-dispatch 1, action-wire 25, consensus 2, dex-registry 24, foundation 30, foundation/vendored-crates 98, risk 5, risk/vendored-crates 3.

`0x2f14860` is undecided and its window on main does not match. `0x5a22910` and `0x5a22c10` are undecided; their windows, which did not match, are no longer on main.
`0x54e46c0 0x54e50b0 0x55c2db0 0x55c4cc0 0x55c86c0` lost such windows too; the order of the code gives them to exchange.

## The rest of the bar, for the 857 owned functions

| Part | Done | Open |
|---|---|---|
| Unwind record (`unwind.tsv`) | 766 equal | 21 differ in padding only; 70 have no verdict (22 of them have no window). None is recorded as different |
| `.rodata` addresses (`data.tsv`) | 791 of 929 in a data window | 138, used by 69 functions |
| `.data.rel.ro` addresses (`data.tsv`) | 304 of 339 in a data window | 35, used by 47 functions |
| `.data` addresses (`data.tsv`) | all 6 in a data window | 0 |
| Functions called or jumped to (`calls.tsv`) | 1,807 of 1,814 have a matching window | 6 have none: `0x22f8440` `0x2a918f0` `0x421b2e0` `0x469f430` `0x46decb0` `0x4e386d0`; `0x298d2f0` (alloy_primitives) has a window that does not match |
| Functions only taken by address | all 14 | 0 |

A further 512 calls go through a pointer and have no fixed target. "In a data window" means that a registered window holds the address. It does not mean that the reference was compared.

## Rules, in order

1. `by-hand`: `decisions.tsv`. Each row states its reason, and the conditions in the third column are tested in the binary. 21 rows are the rulings of 2026-12-25 that give field visitors of action payloads to action-wire. 18 more are the same case: the visitors of `CDepositAction2`, of `toggleSpotDusting` and of the variants of SpotDeployAction.
2. What the function itself shows (`Decider._own`): types, private quantity types, own lines, type names, field names, runs. `spec.py` has every list with its reason.
3. Any other type in a serde text: its owner in `type-owners.tsv`.
4. `field-key`: a serialize_field instance that writes a key of SpotMeta or TokenInfo. The JSON bodies of 55 and 201 bytes write only the key and are library, as the rulings (group B2) say. The MessagePack instances hold the value as well and count here.
5. Drop glue: library. `copy`: same code as an owned function, same lines. Then the open-lead rulings, a dependency tag, and closures in library generics.
6. `module-order`: both nearest functions with lines of their own belong to one other module. This is the bracket of `RE-001-node115-open-lead-rulings`.
7. `mixed-lines`: a function that also has lines of books.rs, clearinghouses.rs or other files is not assets. 74 have no known owner (`other:open`).
8. `reached-type`, `reached-only`, `label-type`, then the owner on main or `undecided`.

A line of qtys, perp_meta.rs or spot_meta.rs alone decides nothing: 783 functions hold one, and the compiler puts them into every component.

## Questions that change the count

- **Generics that name a quantity.** 98 owned functions are tagged vendored-crates on main, most of them serde code for one `Px`, `Sz` or `Ntl`. They count here because the rulings move serde code that names a type to the owner of the type.
- **EvmContract** is evm in the type table. It counts here because it is a field of TokenInfo and its writers stand in all three runs of spot_meta.rs.
- **25 functions are claimed twice.** RegisterAssetRequest, TokenSpec, PerpCoin and SideMap are assets in the type table, but action payloads carry them. All 25 functions that this list proposes to move from action-wire are also counted by `RE-010-node115-action-wire-binary-inventory`. An owner of the types decides them; all have matching windows. dex-registry holds 22 more windows of RegisterAssetRequest and RegisterAssetRequest2.
- **`0x3c418a0` and `0x2925500`** count as reached only from RegisterAssetRequest2. They read an enum, perhaps MarginMode, which is a type of risk.
- **Methods inlined into larger runs.** 185 registered functions carry only inlined lines or nothing at all. The module of their source decides them, and the binary does not show it.

## Limits

- The runs rest on the order of functions in a code unit. That rule was right for 118 of 121 known functions in the hold-out test of the open-lead rulings. It is not proof for one function.
- `label-type` (25 rows) uses the type that the packet of the window names; the function shows none. It only takes functions out of assets.
- The registry gives the dependency tag and the drop-glue label. `reached-only` applies only where main has no owner or assets. 292 functions (197,924 bytes) registered elsewhere are also reached from assets only (`paths` = assets, rule `owner-on-main`). They keep their owner and are mostly map code of base.
- Functions whose types were recovered from memory layout only (clones of TokenGenesis and Aqav2TokenInfo) are undecided.
- An owned function that shows nothing of the above, has no window and has no owned caller, callee or neighbour would be missed.
- Apart from the 25 functions above, the other inventories (foundation, staking, vaults, l1-shared, fees, bridge, transport) count no function that is owned here. One answer differs for six functions: `0x1812940 0x1c29280 0x2f97a50 0x33c52f0 0x47ea220 0x4ab6930` read something that is only used inside FeeTracker. They are `other:fees` here, but the fees inventory leaves them with assets because they name no type of fees.

## Files and reproduction

`inventory.tsv` (all decisions), `open.tsv`, `moves.tsv`, `unwind.tsv`, `data.tsv`, `calls.tsv`, `summary.json`, `measure.json`, `registered.tsv` (owners of functions outside the table that the rules look at), `offline.log` (output of the two checks).

```
python3 research/work-items/RE-001-node115-assets-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-assets-binary-inventory/measure.py --check
python3 -B tools/run_tests.py --only tests/test_assets_binary_inventory_115.py
```

The first run decodes the whole `.text` (one to two minutes) and keeps the result under `work/`, which git ignores. The code is new and under the MIT license.
