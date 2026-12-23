# RE-009 node 115: owner-checked storage function inventory (issue 3910)

- Component: `storage` (scope `db/*` in `research/components.json`).
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing is executed; the
  inputs are repository tables derived from the binary.
- Claim: a first step toward an honest `total_function_windows` for storage. It **narrows** the
  function set; it does not settle it. One window is re-owned (below); none is added or removed, and no gate
  changes.

## Why

The [mapped inventory](../RE-009-node115-storage-mapped-inventory/README.md) lists 176 functions
(127,957 B) found from `db/src` Locations, registered storage windows and snapshot-selector source
citations. Since it was written, the [owner audit](../RE-009-i3910-storage-owner-audit/README.md) and
the RE-001 owner table showed that part of it is not storage code, and it misses storage windows
registered later. A denominator built on it would count other components.

## Method

`inventory.py` takes as candidates the 176 inventory rows, every function that
[RE-001 owners.tsv.gz](../RE-001-node115-function-owners/README.md) gives to `component:storage`, and every
registry window with component `storage` (`research/byte-windows.json` and its shards). Registry rows for those addresses are pinned in `registry.tsv`
(registry at `9b586d10f9` plus the re-own below), so `--check` is deterministic; `--drift` lists live registry rows that
differ from the pin. The decision rules are in the script docstring. In short: a dependency tag or a
sysroot/crate owner is `upstream`; another registered component, or an RE-001 owner naming another
component with no storage window, is `elsewhere`; storage code is `proved` when RE-001 class is
`proved`, else `lead`. A function counts as compared when a storage window without dependency tag has
the same extent.

## Result (`offline.log`)

| Decision | Functions | Bytes | Compared functions | Compared bytes |
| --- | ---: | ---: | ---: | ---: |
| proved storage | 27 | 49,084 | 27 | 49,084 |
| lead storage | 112 | 59,852 | 99 | 46,411 |
| undecided | 3 | 1,490 | 0 | 0 |
| upstream (dependency code) | 455 | 147,289 | n/a | n/a |
| elsewhere (other component) | 74 | 48,527 | n/a | n/a |

Refreshed 2026-12-23 with `--write` against the live registry at `85c1d483ea` (671 candidates, 306,242 B).
The 2026-12-22 refresh (`507fa6c99f`, 668 candidates) gave 27 proved (all compared) and 116 lead (101 compared). Drift since then:
the savep writers `0x422f030`, `0x26a4e10`, `0x50dd6e0`, `0x50df110` are now registered `evm` (lead -> elsewhere),
`0x422ebf0` moved back from `evm` to `storage`, and `0x2305a10` is now a `foundation`/`rust-alloc` window;
the drop glue `0x26b51d0`, `0x18a49a0`, `0x2781840` is registered `storage`/`rust-core` (upstream).
The 2026-12-18 refresh gave 27 proved (26 compared) and 118 lead (102 compared); the
first pin (registry `9b586d10f9`) gave 28 proved (22 compared) and 110 lead (78 compared).

Of the 176 old inventory rows, 68 (44,760 B) are registered to or owned by another component
(evm 35, foundation 16, info-api 6, node-runtime 6, abci 3, evm-rpc 1, assets 1), 11 (6,213 B) are upstream code
and 3 (1,490 B) are undecided. 45 storage functions (33,442 B) are outside the old inventory.

All 27 proved functions are now compared (`0x183e710`, own-type, 1,983 B, was the last one; see
[archive-bin](../RE-009-i3910-archive-bin/README.md)). `0x2b2be60` (1,681 B,
RE-001 own-location: it loads the `db/src/block_reader.rs:29` Location) is registered by
[point-task](../RE-009-i3910-point-task/README.md) as a Tokio `raw::poll` dependency window, so it
counts as upstream here; the closure inlined into it is storage code. 13 lead functions (13,441 B) are
not compared; `offline.log` lists them.

## Observations, inferences, unknowns

- Observation: `0x2dc2a60`/`0x2dc31b0` (L1Map entry code) and `0x26a5890`/`0x26a5f70` (state writer,
  registered `info-api`) are called only from info-api L4 order producers. Issue 3910 lists them as
  storage inventory; this table puts them under `elsewhere`.
- Observation: `0x1696db0` is registered `storage`; RE-001 still records `component:exchange` from an
  older registry claim (class `lead`). The script keeps the registry owner and reports `conflict` only
  when the RE-001 class is `proved`.
- Observation, re-owned: the one `conflict` was `node115-upper-twin-5c15220` (61 B), registered `storage` as
  "masked twin of FDE 0x1692bf0". Its code equals 0x1692bf0, but its three destinations (0x167b550,
  0x44d668, 0x64df6f0) are those of `0x16a1b60`, the `rust-core` twin of `core::fmt` alternate lowercase
  display 0x292c620; 0x1692bf0 uses 0x1696d50 and 0x43b857 instead. The live registry entry now reads
  component `foundation`, dependency `rust-core`, with that label; evidence and source are unchanged.
  `offline.log` holds the objdump destinations.
- Inference: the 145 storage functions (proved plus lead) are an upper estimate of the first-party set
  among these candidates. The 118 lead rows rest on registry claims or RE-001 lead rules, not proofs.
- Observation (`--callees`, `offline.log`, live registry at `85c1d483ea`): the direct `call`/`jmp` targets of
  the proved and lead functions that are not candidates are 178 functions (77,192 B). 169 have a registry window,
  all of another component or with a dependency tag; 8 more have an RE-001 lead owner outside storage (7 of them
  crates or sysroot). One (626 B) has neither: `0x3d517e0`, called from `0x422f320`; its body calls only
  `sysroot:core`/`sysroot:alloc`/`crate:rmp` functions and the allocator (drop-glue or generic shape; inference,
  not proved). The two 696 B callees of the 2026-12-22 run (`0x18a49a0`, `0x2781840`) are now registered as
  `drop_in_place<CheckedArchiveRow>` (`rust-core`) by [archive-row-drop](../RE-009-i3910-archive-row-drop/README.md).
  So one call level adds no first-party storage function to the candidates.
- Unknown: storage functions that cite no `db/src` Location, are not registered and are not given to
  storage by RE-001 are not candidates here. `total_function_windows` therefore stays `null`.

## Reproduce

```sh
git lfs pull --include research/work-items/RE-001-node115-function-owners/owners.tsv.gz
python3 research/work-items/RE-009-i3910-storage-inventory-owners/inventory.py --check
python3 research/work-items/RE-009-i3910-storage-inventory-owners/inventory.py --drift
python3 tools/run_tests.py --only tests/test_storage_inventory_owners_3910_115.py
```
