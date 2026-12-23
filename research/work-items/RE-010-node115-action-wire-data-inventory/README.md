# RE-010 #3912: data and vtables that the action-wire inventory functions refer to

- Component: `action-wire` (issue #3912). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The binary is
  read as data and never run.
- Claim status: observation for addresses, sections, relocations, Location files and reference counts. Inference for
  the kind `vtable`, which rests on word layout. No data is compared with rebuilt data here; no window or gate changes.

## Question

Which data must be reproduced along with the 4,576 counted functions of the
[action-wire function inventory](../RE-010-node115-action-wire-function-inventory/README.md), and how much of it does a
registered data window cover?

## Method

[data.py](data.py), [coverage.py](coverage.py) and [locations.py](locations.py) are the scripts of
[RE-009-node115-abci-data-inventory](../RE-009-node115-abci-data-inventory/README.md) (from
RE-006-i3915-orderbook-data-inventory) with one change: the input is [functions.tsv](functions.tsv), the counted rows
(sets A, B, M, C) of the function inventory `inventory.tsv` at main 4a693ac630, copied here so that later inventory
reruns do not move this result. All outputs are in [offline.log](offline.log).

## Result

The 4,576 functions refer to 7,148 distinct data addresses ([data.tsv](data.tsv), with the number of referring
functions). The window column of [coverage.tsv](coverage.tsv) is a snapshot of `research/data-windows/*.json` at main
4a693ac630.

| Section | Kind | Addresses | Covered by a data window |
| --- | --- | ---: | ---: |
| `.rodata` | constant or text | 5,750 | 4,215 |
| `.data.rel.ro` | pointer table | 990 | 851 |
| `.data.rel.ro` | vtable | 256 | 163 |
| `.data.rel.ro` | panic `Location` | 147 | 132 |
| `.data.rel.ro` | other | 1 | 0 |
| `.data` | other | 4 | 0 |

Covering windows by component (snapshot): action-wire 3,939, `library:foundation` (foundation with a dependency tag)
893, risk 87, `library:action-wire` 66, orderbook 62, dex-registry 50, assets 49, staking 36, bridge 32, foundation 31,
exchange 27, vaults 21, others fewer than 20 each (full list in offline.log). A covering window of another component is
shared data (for example a common string or error vtable); this packet does not decide its owner.

The vtables have 159 distinct methods (62 of them inventory functions) and 11 distinct drop functions.

**Locations.** 15 referenced Locations are open. 11 name action-wire files: `l1/src/action/user_outcome.rs` 4,
`rmp_signable.rs` 3, `vault_transfer.rs` 2, `withdraw3.rs` 2. These are the Locations of the
[action-wire closure](../RE-010-node115-action-wire-closure/README.md) table apart from `vote_global.rs`, whose
functions are not in the counted set (open `location-minority` in the function inventory). The other 4 open Locations
name vendored crates (primitive-types 2, itoa 1, rayon 1) and are not action-wire data.

## What this means for the action-wire gate

- Open action-wire-owned data that is certain: the 11 Locations above (and the two `vote_global.rs` Locations if those
  functions are counted later).
- Open with the owner still to decide: 1,535 `.rodata` constants, 139 pointer tables, 93 vtables, 5 other words. Most
  `.rodata` constants are serde name strings and error texts; which of them action-wire owns needs a per-item rule.
- No identity claim follows from this list.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-action-wire-data-inventory/data.py
python3 research/work-items/RE-010-node115-action-wire-data-inventory/coverage.py
python3 research/work-items/RE-010-node115-action-wire-data-inventory/locations.py
python3 tools/run_tests.py --only tests/test_action_wire_data_inventory_115.py
```
