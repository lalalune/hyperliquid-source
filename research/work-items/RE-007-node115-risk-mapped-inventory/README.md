# RE-007 Node #115 Unified `risk` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `risk` (Issue #3916 — Clearinghouses and risk: `l1/clearinghouse/*`, `l1/spot_clearinghouse/*`)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` panic `Location` structs (via `.rela.dyn` + `.rodata`), `.rodata` source-path literals and numeric constants, instruction anchors, and static `E8` call edges. Supports the `risk` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending uncompared outbound callee attribution and closure of remaining unmatched FDEs).

## Purpose (Closes Dec 11 `review.json` `mapped` Gap)

The December 11 review rated `risk` `mapped` only `partially_supported` because `RE-007-node115-risk-closure` rested on a panic-`Location` LEA scan (117 Location-referencing FDEs + 7 business FDEs = 124 FDEs, missing non-panicking/inlined/generic `risk` functions, conflating cross-component caller-inliners into `risk`, lacking an entrypoint/call-graph review, leaving `impl_outcome.rs` `0x3bf2be0` and `0x46ef710` unresolved, and depending on ignored `work/index/node-115-fde.tsv`).

This unified inventory resolves every Dec 11 `mapped` gap directly against `artifacts/node/115/hl-node` `.eh_frame`, `.rodata`, `.data.rel.ro`, and `.rela.dyn` (zero dependence on ignored `work/` files):

1. **Unifies all 651 registered `risk` byte-windows (`213,149 B`)** (`644` offset-aligned/registered + `7` extent mismatches honestly tracked without inflating match credit: `0x24e5d00`, `0x2951bf0`, `0x29f9d30`, `0x2a15d80`, `0x2a17750`, `0x3bebd70`, `0x44831a0`).
2. **Enumerates 730 non-panicking owned `risk` FDEs** completely absent from the 117-FDE panic-`Location` census (margin-table lookups/tiers/folds, serde/RMP visitors & serializers, `Debug`/`Display` impls, spot balance guards/holds, oracle helpers, and borrow-lend codecs).
3. **Reconciles all 124 `RE-007-node115-risk-closure` FDEs (`117` Location-referencing + `7` disjoint business FDEs)** cleanly without caller-inliner inflation:
   - `88` owned in unified `risk` (`82` from the 117 Location census + `6` of the 7 disjoint business FDEs).
   - `6` registered under sibling components (`evm`: 2 [`0x38e76f0`, `0x38e8e40`], `assets`: 1 [`0x3bfa910`], `orderbook`: 1 [`0x3d987f0`], `info-api`: 1 [`0x514d080`], `exchange`: 1 [`0x3bfd020`]) — formally separated as cross-component caller-inliners.
   - `30` unregistered caller-inliner bodies whose panic `Location`s belong to higher-level callers (`l1/src/exchange/`, `l1/src/dex_registry/`, `info_server/`, `l1/src/books.rs`, `base/src/bucket_guard.rs`) — formally excluded and tabulated in `excluded_caller_inliners.tsv` (`44` total excluded caller-inliners / `373,399 B` including `8` caller-inliners cited in source comments).
4. **Includes all 72 strictly `risk`-bracketed residual `.eh_frame` FDEs (`85,610 B`)** (verified free of higher-level caller panic `Location`s) plus **142 owned `#115` `.eh_frame` FDEs** cited across all 58 `risk` implementation paths in `research/components.json`.
5. **Resolves all Dec 11 open mapping items directly from the binary:**
   - `l1/src/spot_clearinghouse/impl_outcome.rs` `0x3bf2be0..0x3bf442e` (`6,222 B`, Location `0x6476648`, `17` static `E8` callees) is verified and mapped inside the unified owned `risk` inventory.
   - `0x46ef710..0x46f312f` (`14,879 B`, previously noted as a `spot_dusting` open unknown) is `<L1Error as Display>::fmt`, already registered and mapped under `action-wire` (`node115-fp-action-wire-display-46ef710`).
   - All 3 `src/clearinghouse` dependency crates noted in Dec 11 `review.json` are tracked in `research/components.json` under their owning components (`src/node115-oracle-named-admission` -> `action-dispatch`, `src/node115-outcome-account-projection` -> `exchange`, `src/node115-outcome-fraction-scale` -> `exchange`).

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Observed `risk` source files in `.rodata` (`clearinghouse/*` + `spot_clearinghouse/*`) | 14 |
| Verified `.data.rel.ro` panic `Location` structs (via `.rela.dyn` + `.rodata`) | 82 |
| Closure FDEs reconciled (`117` Location + `7` business) -> owned / sibling / excluded | 88 / 6 / 30 |
| Registered `risk` byte-windows at snapshot (`644` aligned + `7` extent mismatches) | 651 (`213,149 B`) |
| `src/` owned cited FDEs across 58 `risk` implementation paths (`8` caller-inliners excluded) | 142 |
| Strictly `risk`-bracketed residual `.eh_frame` FDEs | 72 (`85,610 B`) |
| **Unified distinct owned `#115` `.eh_frame` FDEs** | **812** |
| **Unified owned `.text` span** | **460,800 B** |
| Non-panicking owned `risk` FDEs (absent from 117-FDE Location census) | 730 |
| Excluded caller-inliner FDEs (`excluded_caller_inliners.tsv`) | 44 (`373,399 B`) |
| Verified `.rodata` literals / constants / instruction anchors | 18 / 7 / 7 |
| Static `E8` call edges internal to unified `risk` set | 129 |
| Distinct inbound `risk` entrypoints called from 13 sibling components | 275 |
| Distinct uncompared outbound `E8` callees | 230 |

## Subdomain Breakdown (812 Owned FDEs)

`serde_rmp_wire`: 229, `other_risk`: 213, `oracle_and_pricing`: 134, `clearinghouse_positions_and_liquidation`: 118, `spot_clearinghouse_and_outcomes`: 46, `margin_tables_and_folds`: 45, `book_and_collection_helpers`: 11, `debug_display_fmt`: 9, `borrow_lend_and_questions`: 7.

## Static `E8` Call Graph (Entrypoints & Downstream Boundary)

- **Inbound registered callers (275 distinct `risk` entrypoints):** `foundation` (313), `dex-registry` (43), `action-wire` (26), `assets` (19), `orderbook` (13), `action-dispatch` (9), `evm` (8), `info-api` (5), `staking` (3), `exchange` (2), `bridge` (1), `fees` (1), `vaults` (1).
- **Outbound registered callees:** `foundation` (1,374), `action-wire` (32), `assets` (26), `evm` (22), `action-dispatch` (17), `node-runtime` (7), `dex-registry` (3), `fees` (2), `serialization` (1), `staking` (1), `storage` (1), plus `230` distinct uncompared outbound callees.

## Reproduce & Verify

```sh
python3 research/work-items/RE-007-node115-risk-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_risk_mapped_inventory_115
(cd research/work-items/RE-007-node115-risk-mapped-inventory && sha256sum -c MANIFEST.sha256)
```
