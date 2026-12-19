# RE-001: foundation owned function inventory (node #115)

- **Component:** foundation (issue #3906). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data; nothing is executed.
- **Claim status:** extents and registrations are observations; ownership is an inference, stated per class and
  taken from the [RE-001 owner table](../RE-001-node115-function-owners/README.md). No gate changes.
  `total_function_windows` stays null: 475 counted rows are leads, not proofs.

## What it does

It lists every function that a foundation source names and gives each one a class. Sources: the owner table rows with owner
`component:foundation`, the functions whose only first-party panic Locations are `base/src` files
([location-functions.tsv](../RE-001-node115-fde-component-ownership/location-functions.tsv), components `foundation`), and the
[mapped inventory](../RE-001-node115-foundation-mapped-inventory/README.md). The mapped inventory partly picked functions by address
("foundation-bracketed residual"), which is a lead, not ownership.

[inventory.tsv](inventory.tsv) holds the counted classes, [candidates.tsv](candidates.tsv) the rest. [records.json](records.json)
names the mapped inventory in `replaces_scope_of`, and `tools/catalogue.py` then takes the foundation scope ("Known code") from
this inventory instead of the mapped one. A packet must opt in with this key; no other module changes.

| Class | Functions | Bytes | Counted | Evidence |
| --- | ---: | ---: | --- | --- |
| `registered` | 5,930 | 4,468,167 | yes | a first-party foundation window starts here (registry snapshot [registry.tsv](registry.tsv)) |
| `proved-own-type` | 8 | 18,605 | yes | owner table: derive string names a foundation type |
| `base-location` | 117 | 244,064 | yes | only `base/src` Locations; base files travel (inlined into users), so this is a strong lead, not proof |
| `lead-inventory` | 216 | 289,138 | yes | owner table lead: only the mapped inventory lists it |
| `lead-callers-first-party` | 235 | 172,519 | yes | owner table lead: all direct callers are foundation |
| `lead-type-unsettled` | 23 | 81,759 | yes | owner table lead: names a type whose owner is a guess |
| `lead-inlined-location` | 1 | 871 | yes | owner table lead: most Locations are foundation |
| `registered_elsewhere` | 1,570 | 3,401,890 | no | window registered to another module or a library |
| `owner-elsewhere` | 80 | 662,578 | no | owner table proves another owner, e.g. `0x199ce60` Exchange, `0x40ebcb0` FeeTracker |
| `lead-elsewhere` | 47 | 138,476 | no | owner table leads to another owner |
| `unknown` | 7 | 10,479 | no | no owner evidence |

Total 8,234 functions; counted 6,530 functions, 5,275,123 bytes. Leads are counted, so the scope does not shrink
just because an owner is undecided.

## Effect on the foundation scope

From [scope.py](scope.py) ([offline.log](offline.log)), registry at this commit:

| Scope | Functions | Bytes | Matched bytes | Share |
| --- | ---: | ---: | ---: | ---: |
| before (mapped inventory) | 6,507 | 5,894,486 | 4,515,949 | 76.6% |
| after (this inventory) | 6,630 | 5,326,224 | 4,515,949 | 84.8% |

The 134 functions (811,533 B) that leave the scope are the `owner-elsewhere`, `lead-elsewhere` and `unknown` rows. The 257 that
join (243,271 B) are owner-table leads that the mapped inventory never listed, mostly `lead-callers-first-party`. The scope also counts
every registered first-party foundation window outside this inventory. No window is added or moved, so matched bytes do not change.

## Limits

- Leads stay leads. [Component ownership](../RE-001-node115-fde-component-ownership/README.md) found a single calling component right in
  168 of 1,677 cases, so `lead-callers-first-party` is a work list.
- Some unregistered counted rows are also listed by inventories of other modules (see offline.log). Mapped inventories that the
  catalogue counts can count them too, so module scopes can overlap.
- The owner table is a snapshot. `--live` reports registry changes since this snapshot and never fails on them.

## Check

```sh
git lfs pull
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/inventory.py --live
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/scope.py
python3 -B tools/run_tests.py --only test_foundation_owned_inventory_115.py
```
