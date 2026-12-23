# RE-001: foundation owned function inventory (node #115)

- **Component:** foundation (issue #3906). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data; nothing is executed.
- **Claim status:** extents and registrations are observations; ownership is an inference, stated per class and
  taken from the [RE-001 owner table](../RE-001-node115-function-owners/README.md). No gate changes.
  `total_function_windows` stays null: 243 counted rows are leads, not proofs.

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
| `registered` | 6,031 | 4,568,520 | yes | a first-party foundation window starts here (registry snapshot [registry.tsv](registry.tsv)) |
| `proved-own-type` | 1 | 3,669 | yes | owner table: derive string names a foundation type |
| `base-location` | 110 | 234,932 | yes | only `base/src` Locations; base files travel (inlined into users), so this is a strong lead, not proof |
| `lead-inventory` | 107 | 192,693 | yes | owner table lead: only the mapped inventory lists it |
| `lead-callers-first-party` | 118 | 102,657 | yes | owner table lead: all direct callers are foundation |
| `lead-type-unsettled` | 17 | 55,081 | yes | owner table lead: names a type whose owner is a guess |
| `lead-inlined-location` | 1 | 871 | yes | owner table lead: most Locations are foundation |
| `registered_elsewhere` | 1,734 | 3,623,726 | no | window registered to another module or a library |
| `owner-elsewhere` | 59 | 568,016 | no | owner table proves another owner, e.g. `0x199ce60` Exchange, `0x40ebcb0` FeeTracker |
| `lead-elsewhere` | 49 | 127,902 | no | owner table leads to another owner, or (caller rule) every direct caller is registered to one other first-party component |
| `unknown` | 7 | 10,479 | no | no owner evidence |

Total 8,234 functions; counted 6,385 functions, 5,158,423 bytes. Leads are counted, so the scope does not shrink
just because an owner is undecided.

## Caller rule (2026-12-19)

The owner table leads a function to foundation when only the mapped inventory lists it, when its callers looked first-party
foundation, or when it names a type whose owner is a guess. [callers.py](callers.py) decodes the direct callers of every
row from the image (call and jump edges of the RE-001 component-ownership decoder) into [callers.tsv](callers.tsv).
When every direct caller of such a lead row is a window registered to one other first-party component (no dependency
tag), the row becomes `lead-elsewhere` and is not counted. That applies to 8 rows (11,944 B): `0x15494d0` info-api,
`0x26aa030` transport, `0x2c7e9d0` node-runtime, `0x2fc7210` risk, `0x334d170` exchange,
`0x4ddd750` action-dispatch, `0x4dddf70` orderbook, `0x50d9c50` abci (offline.log; `0x50e7c90` and `0x50e3dc0` have since been registered). Observation: the call edges and
the callers' registrations. Inference: the owner; a lone caller is a lead, not a proof, so the rows stay leads, just not
foundation ones. Rows whose callers carry a dependency tag (serde_json or rmp_serde generics calling a derived element
body) are left alone: there the element type decides the owner, not the caller.

## Effect on the foundation scope

From [scope.py](scope.py) ([offline.log](offline.log)), registry at this commit:

| Scope | Functions | Bytes | Matched bytes | Share |
| --- | ---: | ---: | ---: | ---: |
| before (mapped inventory) | 6,592 | 5,933,603 | 4,776,778 | 80.5% |
| after (this inventory) | 6,608 | 5,372,292 | 4,776,778 | 88.9% |

The 113 functions (700,174 B) that leave the scope are the `owner-elsewhere`, `lead-elsewhere` and `unknown` rows. The 129 that
join (138,863 B) are owner-table leads that the mapped inventory never listed, mostly `lead-callers-first-party`. The scope also counts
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
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/callers.py --check
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/inventory.py --live
python3 -B research/work-items/RE-001-node115-foundation-owned-inventory/scope.py
python3 -B tools/run_tests.py --only test_foundation_owned_inventory_115.py
```
