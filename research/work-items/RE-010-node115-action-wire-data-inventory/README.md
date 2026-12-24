# RE-010 #3912: data and vtables that the action-wire inventory functions refer to

- Component: `action-wire` (issue #3912). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The binary is
  read as data and never run.
- Claim status: observation for addresses, sections, relocations, Location files and reference counts. Inference for
  the kind `vtable`, which rests on word layout. No data is compared with rebuilt data here; no window or gate changes.

## Question

Which data must be reproduced along with the 4,610 counted functions of the
[action-wire function inventory](../RE-010-node115-action-wire-function-inventory/README.md), and how much of it does a
registered data window cover?

## Method

[data.py](data.py), [coverage.py](coverage.py) and [locations.py](locations.py) are the scripts of
[RE-009-node115-abci-data-inventory](../RE-009-node115-abci-data-inventory/README.md) (from
RE-006-i3915-orderbook-data-inventory) with one change: the input is [functions.tsv](functions.tsv), the counted rows
(sets A, B, M, C) of the function inventory `inventory.tsv` at main 240af1f866, copied here so that later inventory
reruns do not move this result. All outputs are in [offline.log](offline.log).

## Result

The 4,610 functions refer to 7,181 distinct data addresses ([data.tsv](data.tsv), with the number of referring
functions). The window column of [coverage.tsv](coverage.tsv) is a snapshot at main 240af1f866 of every file that
`research/byte-windows.json` and `research/data-windows.json` list (the registries and all their shards, as `overlaps.py`
reads them). The first version of this packet (main 4a693ac630, 4,576 functions) read only `research/data-windows/*.json`
and so missed data windows held in the root registry and in work-item `candidates.json` files.

| Section | Kind | Addresses | Covered by a data window |
| --- | --- | ---: | ---: |
| `.rodata` | constant or text | 5,777 | 4,218 |
| `.data.rel.ro` | pointer table | 992 | 866 |
| `.data.rel.ro` | vtable | 256 | 223 |
| `.data.rel.ro` | panic `Location` | 151 | 147 |
| `.data.rel.ro` | other | 1 | 0 |
| `.data` | other | 4 | 0 |

Covering windows by component (snapshot): action-wire 4,015, `library:foundation` (foundation with a dependency tag)
900, risk 87, `library:action-wire` 66, orderbook 62, dex-registry 50, assets 49, staking 36, bridge 32, foundation 31,
exchange 27, vaults 22, others fewer than 20 each (full list in offline.log). A covering window of another component is
shared data (for example a common string or error vtable); this packet does not decide its owner.

The vtables have 159 distinct methods (62 of them inventory functions) and 11 distinct drop functions.

**Locations.** 4 referenced Locations are open, and all name vendored crates (primitive-types 2, itoa 1, rayon 1); they
are not action-wire data. Every referenced Location in an action-wire file (`l1/src/action/user_outcome.rs` 4,
`rmp_signable.rs` 3, `vault_transfer.rs` 2, `withdraw3.rs` 2) is covered now
([RE-010-node115-action-wire-locations](../RE-010-node115-action-wire-locations/README.md)).

## What this means for the action-wire gate

- No action-wire Location referenced by the counted functions is open.
- Open with the owner still to decide: 1,559 `.rodata` constants, 126 pointer tables, 33 vtables, 5 other words. Most
  `.rodata` constants are serde name strings and error texts; which of them action-wire owns needs a per-item rule.
- No identity claim follows from this list.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-action-wire-data-inventory/data.py
python3 research/work-items/RE-010-node115-action-wire-data-inventory/coverage.py
python3 research/work-items/RE-010-node115-action-wire-data-inventory/locations.py
python3 tools/run_tests.py --only tests/test_action_wire_data_inventory_115.py
```
