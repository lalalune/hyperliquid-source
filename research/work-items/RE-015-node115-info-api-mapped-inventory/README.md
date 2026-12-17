# RE-015 Node #115 Unified `info-api` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `info-api` (`info_server/*`, Issue #3921)
- **Claim status:** Direct static observation for all `.eh_frame` FDE extents, `.data.rel.ro` `Location` structs, `InfoRequest` wire variants, `.rodata` literals, instruction anchors, `.rodata` jump tables, and static `E8` call edges. Supports the `info-api` `mapped` gate only (`total_function_windows_for_identity` stays `null` pending attribution of uncompared outbound callees).

## Purpose (Closes Dec 11 `review.json` `mapped` Gap)

The December 11 review rated `info-api` `mapped` only `partially_supported` because `RE-015-node115-info-api-closure` (131 FDEs) was anchored solely on panic `Location` records, omitting non-panicking `info_server` functions (serde response serializers, boxed/inlined async query futures, and HTTP router/handler glue).

This packet unifies all binary-backed `info-api` inventories directly against raw `artifacts/node/115/hl-node` (zero dependency on `work/index/`) and cleanly separates sibling-owned FDEs into `registered_elsewhere` with zero ownership inflation:

1. **Legacy panic-`Location` closure (`RE-015-node115-info-api-closure`):** 7/7 `info_server/src/*.rs` files, 43/43 `.data.rel.ro` `Location` structs verified via `.rela.dyn`, 131 Location-referencing FDEs, 55/55 `InfoRequest` wire variants at `0x643a9e0`, 14 `.rodata` literals, and 4 instruction anchors.
2. **All live registered `info-api` byte-windows:** 417/417 windows (`172,526 B`, 0 extent mismatches against `.eh_frame`).
3. **Request dispatcher future (`RE-015-node115-info-api-dispatcher-map`):** 79 FDEs covering `0x29738e0` (55-arm poll, 15,481 B), `0x29ebca0` (56-state drop, 227 B), all 53 vtable poll/drop pairs, and jump tables `0x5fff80`/`0x600060`/`0x600a70`.
4. **Per-variant ABCI query chain (`RE-015-node115-info-api-query-map`):** 184 outer/inner boxed poll, locked wrapper, and timed closure FDEs plus 21 state-pointer reader FDEs across the 55 request arms.
5. **Master `InfoResponse::serialize` dispatch & response serializers:** `0x2f00c30` (`3,209 B`), its 55-entry jump table at `0x642598`, all 53 distinct `serde_json` wrapper FDEs (`0x2ef*`), and 53 inner struct/enum serializer FDEs (`0x2ea*`..`0x2f1*`).
6. **HTTP `/info` router/handler & crate citations:** `0x2e3ed10` (`10,179 B`, `handle_request_rate_limiter`, `user_ip`, `"/info"`, `"Web /info"`), 59 `src/`-cited FDEs across all 4 `implementation_paths` + 3 path-dependency crates (`node115-replica-response-json`, `node115-json-string-scanner`, `node115-json-error-position`), and 47 strictly `info-api`-bracketed residual `.eh_frame` FDEs.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Legacy closure Location FDEs (`RE-015-node115-info-api-closure`) | 131 |
| Live registered `info-api` byte-windows (`0` extent mismatches) | 417 (`172,526 B`) |
| Dispatcher-map FDEs (`0x29738e0`, `0x29ebca0`, 53 vtables) | 79 |
| Query-chain FDEs (outer/inner polls, locked wrappers, timed closures) | 184 |
| State-pointer reader FDEs | 21 |
| `InfoResponse::serialize` wrapper / inner serializer FDEs (`0x2f00c30`, 55 jt entries) | 53 / 53 |
| `src/`-cited FDEs across 7 crate paths | 59 |
| Strictly `info-api`-bracketed residual `.eh_frame` FDEs | 47 |
| **Unified `info-api`-owned `.eh_frame` FDEs** | **569 (`483,549 B`)** |
| Owned non-panicking FDEs (outside 131 panic-Location FDEs) | 438 |
| Sibling-owned FDEs cleanly excluded (`registered_elsewhere`) | 87 (`123,315 B`) |
| Total inventory rows (`inventory.tsv`) | 656 |
| Verified `.data.rel.ro` Locations / `InfoRequest` variants | 43/43 / 55/55 |
| Verified `.rodata` literals / `.text` instruction anchors | 14/14 / 4/4 |
| Verified `.rodata` jump tables (`0x5f45d0`, `0x5fff80`, `0x600060`, `0x600a70`, `0x642598`) | 5/5 (277 entries) |
| Static `E8` call edges internal to owned set | 244 |
| Distinct uncompared outbound `E8` callees | 286 |

`registered_elsewhere` partition (`87` FDEs, excluded from `info-api` ownership): `foundation: 67`, `dex-registry: 8`, `exchange: 4`, `fees: 3`, `risk: 3`, `assets: 1`, `staking: 1`.

## Reproduce & Verify

```sh
(cd research/work-items/RE-015-node115-info-api-mapped-inventory && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_info_api_mapped_inventory_115 -v
```
