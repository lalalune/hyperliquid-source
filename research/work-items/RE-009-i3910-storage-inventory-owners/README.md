# RE-009 node 115: owner-checked storage function inventory (issue 3910)

- Component: `storage` (scope `db/*` in `research/components.json`).
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing is executed; the
  inputs are repository tables derived from the binary.
- Claim: a first step toward an honest `total_function_windows` for storage. It **narrows** the
  function set; it does not settle it. No window is added, removed or re-owned, and no gate changes.

## Why

The [mapped inventory](../RE-009-node115-storage-mapped-inventory/README.md) lists 176 functions
(127,957 B) found from `db/src` Locations, registered storage windows and snapshot-selector source
citations. Since it was written, the [owner audit](../RE-009-i3910-storage-owner-audit/README.md) and
the RE-001 owner table showed that part of it is not storage code, and it misses storage windows
registered later. A denominator built on it would count other components.

## Method

`inventory.py` takes as candidates the 176 inventory rows, every function that
[RE-001 owners.tsv.gz](../RE-001-node115-function-owners/README.md) gives to `component:storage`, and every
registry window with component `storage`. Registry rows for those addresses are pinned in `registry.tsv`
(registry at `ea35af179f`), so `--check` is deterministic; `--drift` lists live registry rows that
differ from the pin. The decision rules are in the script docstring. In short: a dependency tag or a
sysroot/crate owner is `upstream`; another registered component, or an RE-001 owner naming another
component with no storage window, is `elsewhere`; storage code is `proved` when RE-001 class is
`proved`, else `lead`. A function counts as compared when a storage window without dependency tag has
the same extent.

## Result (`offline.log`)

| Decision | Functions | Bytes | Compared functions | Compared bytes |
| --- | ---: | ---: | ---: | ---: |
| proved storage | 28 | 50,765 | 18 | 29,984 |
| lead storage | 128 | 68,836 | 73 | 28,853 |
| undecided | 3 | 1,490 | 0 | 0 |
| upstream (dependency code) | 315 | 92,568 | n/a | n/a |
| elsewhere (other component) | 52 | 33,346 | n/a | n/a |

Of the 176 old inventory rows, 46 (31,235 B) are registered to or owned by another component
(evm 22, foundation 13, info-api 6, abci 3, evm-rpc 1, assets 1), 8 (5,484 B) are upstream code
and 3 (1,490 B) are undecided. 37 storage functions (29,853 B) are outside the old inventory.

The 10 proved functions that are not compared are the open `db/src` items of issue 3910
(`0x25d3f20`, `0x59ffa30`, `0x4468e30`, `0x57c6530`, `0x2b2be60`) plus `0x183e710` (own-type),
`0x2a191e0`, `0x38b3ad0`, `0x4524660` and `0x4e33ef0` (own-location).

## Observations, inferences, unknowns

- Observation: `0x2dc2a60`/`0x2dc31b0` (L1Map entry code) and `0x26a5890`/`0x26a5f70` (state writer,
  registered `info-api`) are called only from info-api L4 order producers. Issue 3910 lists them as
  storage inventory; this table puts them under `elsewhere`.
- Observation: `0x1696db0` is registered `storage`; RE-001 still records `component:exchange` from an
  older registry claim (class `lead`). The script keeps the registry owner and reports `conflict` only
  when the RE-001 class is `proved`. There are none.
- Inference: the 156 storage functions (proved plus lead) are an upper estimate of the first-party set
  among these candidates. The 128 lead rows rest on registry claims or RE-001 lead rules, not proofs.
- Unknown: storage functions that cite no `db/src` Location, are not registered and are not given to
  storage by RE-001 are not candidates here. `total_function_windows` therefore stays `null`.

## Reproduce

```sh
git lfs pull --include research/work-items/RE-001-node115-function-owners/owners.tsv.gz
python3 research/work-items/RE-009-i3910-storage-inventory-owners/inventory.py --check
python3 research/work-items/RE-009-i3910-storage-inventory-owners/inventory.py --drift
python3 tools/run_tests.py --only tests/test_storage_inventory_owners_3910_115.py
```
