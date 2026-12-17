# RE-004 Node #115 Unified `assets` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `assets` (Issue #3908)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.rodata` source-path literals and constants, `.data.rel.ro` panic `Location` structs, instruction anchors, and static `E8` call edges. Supports the `assets` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending uncompared outbound callee attribution).

## Purpose (Closes Dec 11 `review.json` `mapped` Gap)

The December 11 review rated `assets` `mapped` only `partially_supported` because `RE-004-node115-assets-closure` rested on a panic-`Location` census (783 FDEs / 2.02 MB, mostly caller bodies from other components inlining `qtys`/`meta` checks) and only 12 key business FDEs, omitting panic-free `assets` functions (`Debug`/`serde`/`rmp`/`Display` impls, leaf arithmetic, scalar/decimal conversions) and failing to separate owned `assets` FDEs from cross-component caller-inliners.

This unified inventory resolves every Dec 11 `mapped` gap directly against `artifacts/node/115/hl-node` `.eh_frame`, `.rodata`, `.data.rel.ro`, and `.rela.dyn`:
1. **Unifies all 398 registered `assets` byte-windows (`135,291 B`, `0` extent mismatches)** across `serde_rmp_wire` (217), `spot_token_meta` (106), `perp_pdi_meta` (32), `debug_display_fmt` (28), `qtys_arithmetic_domain` (24), `wire_qty_decimal` (6), and `other_assets` (11).
2. **Enumerates 323 non-panicking `assets` FDEs** completely absent from the 783 panic-`Location` census (including leaf arithmetic `sub256_borrow` `0x2ccdd80`, `five_significant_digits` `0x269d520`, `mixed_tuple_threshold` `0x2c6f290`, `perp_notional` `0x276d0f0`/`0x5b00f70`, and `Debug`/`serde`/`rmp`/`Display` impls).
3. **Reconciles all 12 closure key business FDEs** (`11` owned in `assets` + explicit cross-component attribution of `0x3c43150` `PerpMeta_margin_table_lookup_builtin_50_perp_meta_rs_247`, `420 B`, registered under `risk` via `RE-007-node115-margin-resolver` without double-counting).
4. **Reconciles all 783 panic-`Location` FDEs** cleanly into:
   - `188` FDEs (`162,732 B`) owned inside the unified `assets` inventory
   - `90` FDEs (`79,454 B`) registered under 10 sibling components (`risk`: 30, `orderbook`: 21, `fees`: 20, `vaults`: 5, `exchange`: 4, `staking`: 4, `action-dispatch`: 3, `evm`: 1, `l1-shared`: 1, `info-api`: 1) — formally separated as cross-component caller-inliners
   - `505` FDEs (`1,778,380 B`) unregistered caller-inliner bodies explicitly excluded from `assets`-owned scope instead of conflated into `assets`.
5. **Includes all 87 strictly `assets`-bracketed residual `.eh_frame` FDEs (`130,451 B`)** plus all 57 `#115` `.eh_frame` FDEs cited across the 21 `assets` crates in `research/components.json`.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Observed `assets` source-path literals in `.rodata` | 8 |
| Verified `.data.rel.ro` panic `Location` structs (via `.rela.dyn`) | 144 |
| Closure key business FDEs (`assets`-owned + cross-component `risk`) | 11 + 1 |
| Registered `assets` byte-windows at snapshot (`0` extent mismatches) | 398 (`135,291 B`) |
| `src/node115-*` (21 owned crates) + core non-panicking cited FDEs | 57 |
| Strictly `assets`-bracketed residual `.eh_frame` FDEs | 87 (`130,451 B`) |
| **Unified distinct owned `#115` `.eh_frame` FDEs** | **511** |
| **Unified owned `.text` span** | **295,373 B** |
| Non-panicking FDEs in unified set (absent from 783 Location census) | 323 |
| Verified `.rodata` literals / constants / instruction anchors | 8 / 2 / 12 |
| Static `E8` call edges internal to unified set | 85 |
| Distinct uncompared outbound `E8` callees | 191 |

## Outbound Call Graph

Static `E8` calls leaving the unified `assets` set reach registered windows in sibling components (`action-dispatch`: 17, `action-wire`: 18, `consensus`: 1, `dex-registry`: 4, `evm`: 7, `fees`: 1, `foundation`: 829, `node-runtime`: 1, `orderbook`: 1, `risk`: 14) plus 191 distinct uncompared outbound callees.

## Reproduce & Verify

```sh
python3 research/work-items/RE-004-node115-assets-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_assets_mapped_inventory_115
(cd research/work-items/RE-004-node115-assets-mapped-inventory && sha256sum -c MANIFEST.sha256)
```
