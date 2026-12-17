# RE-001 Node #115 Unified `foundation` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032 B`)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (`base/*`, Issue #3906)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `panic::Location` structs, `.data.rel.ro` vtable/function-pointer slots, `.rodata` literals, `.text` anchors, subsystem entrypoints, and static `E8` call edges. Supports the `foundation` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending attribution of uncompared outbound callees and dependency/first-party boundary closure).

## Purpose (Closes Dec 11 `mapped` Review Gaps)

The December 11 review (`RE-001-node115-progress-review-2026-12-11/review.json`) rated `foundation` `mapped` only `partially_supported` because `RE-001-node115-foundation-closure` only emitted per-source-file aggregates over a panic-`Location` proxy (839 referencing FDEs) without:
1. A per-function inventory (`inventory.tsv`: `start_va`, `end_va`, `size`, sources, `base` source files, vtable slot counts, labels) verified directly against `hl-node` `.eh_frame`.
2. De-mixing the 839 `base/src/*` panic-`Location` FDEs to formally exclude caller-owned inliners from sibling crates/dependencies (`151` FDEs transparently isolated in `excluded_caller_inliners.tsv`: `71` registered in sibling components/deps + `80` unregistered mixed first-party callers from `l1`, `node`, `net_utils`, `evm_rpc`, `info_server`, `db`, `global_constants`, `z_forks`).
3. Enumerating Location-free (non-panicking) `foundation` functions such as `Debug`, `serde`, `Visitor`, `L1Map`, `SmallMap`, time, hashing, and guard helpers (`3,859` Location-free registered first-party FDEs out of `4,346` first-party registered `foundation` windows).
4. Data, vtable, and entrypoint coverage beyond `panic::Location` structs (`666` `.data.rel.ro` vtable/fn-ptr slots targeting `159` unified `foundation` FDEs in `vtables.tsv`, plus `20` binary-verified subsystem entrypoints spanning time, logging, wallets/IDs/strings, collections, guards/locking/latency, and runtime utilities).

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| `base/src/*.rs` source files in `.rodata` | 33 |
| `.data.rel.ro` `base/src/*` `panic::Location` structs | 247 |
| Legacy `base/src/*` Location-referencing FDEs | 839 |
| `base`-owned Location FDEs (retained) | 688 |
| Caller-inliner / non-`foundation` Location FDEs (formally excluded) | 151 |
| First-party registered `foundation` byte-windows at snapshot (`dependency` absent) | 4,346 |
| — of which Location-free (non-panicking `Debug`/`serde`/`L1Map`/helpers) | 3,859 |
| `src/node115-*` cited `#115` FDEs across all 52 `implementation_paths` | 130 |
| Strictly `foundation`-bracketed residual `.eh_frame` FDEs | 2,352 |
| **Unified distinct `#115` `.eh_frame` FDEs (`inventory.tsv`)** | **6,923** |
| **Unified `.text` span** | **8,479,199 B** |
| `.data.rel.ro` vtable / function-pointer slots (`vtables.tsv`) | 666 (159 FDEs) |
| Verified subsystem entrypoints across all 6 `foundation` domains | 20 |
| Verified `.rodata` string anchors / `.text` instruction anchors | 9 / 6 |
| Static `E8` call edges internal to unified set | 4,639 |
| Distinct uncompared outbound `E8` callees | 2,873 |
| `total_function_windows` (for `identity`) | `null` |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-foundation-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_foundation_mapped_inventory_115 -v
```
