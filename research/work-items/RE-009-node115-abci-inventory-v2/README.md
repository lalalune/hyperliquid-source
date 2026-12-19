# RE-009: abci function inventory from owners and registry (candidate denominator)

- Component: `abci` (issue #3923). Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: inference with measured accuracy. Ownership comes from `RE-001-node115-function-owners/owners.tsv.gz`, whose classes and hold-out scores are in that packet. Registration comes from the shards in `research/byte-windows/`. Nothing here is a gate decision, and `research/progress.json` is not changed: `total_function_windows` stays `null` until the identity gate is reviewed.
- Replaces as candidate denominator: the 2,485-row `RE-009-node115-abci-mapped-inventory`, whose largest source was the neighbour rule ("strictly abci-bracketed"). A later check found the neighbour rule named the right owner in 78 of 195 cases.

## Rule

A function start (`.eh_frame` FDE) is in the inventory when either holds:

1. `owners.tsv.gz` gives owner `component:abci` (class `proved` or `lead`), or
2. a node115 window with `component: abci` and no `dependency` tag starts there.

Each row says which rule put it there (`basis`), the owner class and rule, and what is registered at that start (`abci`, `other:<component>[/<dependency>]` or `none`).

## Result (main at the commit in offline.log)

| Set | Functions | Bytes |
| --- | ---: | ---: |
| Inventory | 2,639 | 1,383,248 |
| ... by owner table and registry | 2,056 | 714,379 |
| ... by owner table only | 465 | 560,994 |
| ... by registry only | 118 | 107,875 |
| Compared under abci (first-party window at the start) | 2,174 | 822,254 |
| Owner table says abci, registered elsewhere or as a dependency | 192 | 149,715 |
| Not compared | 273 | 411,279 |
| ... of those, owner class `proved` | 22 | 83,404 |
| ... of those, owner class `lead` | 251 | 327,875 |

Owner classes over the whole inventory: 139 proved (223,250 B), 2,475 lead (1,146,006 B), 25 unknown (13,992 B; registry-only rows).

Against the earlier inventory: 2,150 of its 2,485 rows stay (905,980 B). The other 335 rows (299,582 B) are listed in `dropped.tsv`, with the owner the owner table gives them: 180 sysroot (core 112, alloc 48, std 20), 42 published crates (rayon_core, rayon, tokio and others), 108 other components (l1-shared 33, action-wire 18, foundation 11 and others) and 5 unknown.

## What this does not settle

- 2,475 rows rest on `lead` owners, so the inventory is an estimate, not a proved set. The proved core is 139 functions.
- Of the 192 rows the owner table gives abci but the registry does not credit to abci first-party: 131 (104,278 B) carry a `dependency` tag, 97 of them `vendored-crates` (mostly serde instantiations for abci types, filed under the serde generic). Whether these count toward abci is a convention the identity review has to fix. The other 61 (45,437 B) are first-party windows of other components (evm 15, action-dispatch 14, consensus 10 and others). For all 61 the owner table has only a `lead`, so the registry owner stands.
- A window that overlaps a function without starting at it is not counted as compared.
- The registry changes every hour. `build.py` without `--write` reports whether the committed tables still match; a mismatch means the registry moved on, not that the tables were wrong at the time.

## Files

- `build.py`: builds the tables. `--write` writes them.
- `inventory.tsv`: one row per function (start, end, size, basis, owner class, owner rule, registered, in old inventory).
- `dropped.tsv`: rows of the earlier inventory that neither rule keeps.
- `summary.json`: the counts above.
- `offline.log`: the commands and output behind every number here.

## Reproduce

    git lfs pull
    python3 research/work-items/RE-009-node115-abci-inventory-v2/build.py
    python3 tools/run_tests.py --only tests/test_abci_inventory_v2_115.py
