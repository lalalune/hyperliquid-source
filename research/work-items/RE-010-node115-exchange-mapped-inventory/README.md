# RE-010 Node #115 Unified `exchange` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `exchange` (Issue #3919)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `Location` structs, `.rodata` literals/constants, instruction anchors, and static `E8` call edges. Supports the `exchange` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending uncompared outbound callee attribution).

## Purpose (Closes Dec 11 `mapped` Gap for `exchange`)

The December 11 review rated `exchange` `mapped` only `partially_supported` because `RE-010-node115-exchange-closure` (119 FDEs: 102 panic-`Location` FDEs + 17 hand-selected business FDEs) did not unify:
1. All **412** live registered `exchange` byte-windows (`fp-exchange.json` + inline, `0` extent mismatches) covering serde/rmp/Debug/trading/funding/bole/outcome/stake reconstructions.
2. All **193** `#115` FDEs cited across all **18** `exchange` `implementation_paths` crates (`src/exchange` + 17 `src/node115-*` sibling crates) plus **41/41** named clearinghouse, funding, borrow/lend, liquidation, oracle refresh, backstop, stake requirement, trading batch, spot deploy, and token scaling domain anchors.
3. All **151** strictly `exchange`-bracketed residual `.eh_frame` FDEs and full static `E8` call-graph xref classification.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Observed `l1/src/exchange/*.rs` source files | 15 |
| Verified `.data.rel.ro` `Location` structs (via `.rela.dyn`) | 70 |
| Legacy closure FDEs (`RE-010-node115-exchange-closure`: 102 Location + 17 business) | 119 |
| Registered `exchange` byte-windows at snapshot (`0` extent mismatches) | 412 |
| `src/` cited `exchange` FDEs (18 `implementation_paths` crates + 41 domain anchors) | 193 |
| Strictly `exchange`-bracketed residual `.eh_frame` FDEs | 151 |
| **Unified distinct `#115` `.eh_frame` FDEs** | **792** |
| **Unified `.text` span** | **1,514,131 B** |
| FDEs outside panic-`Location` set | 690 |
| Verified `.rodata` literals / constants / instruction anchors | 18 / 5 / 9 |
| Static `E8` call edges internal to unified set | 493 |
| Distinct uncompared outbound `E8` callees | 989 |

## Sibling-Registered Closure Boundary & Outbound Call Graph

Six closure FDEs are registered under sibling components in the byte-window registry (`0x2c58c70` `staking`, `0x2c71250` `action-dispatch`, `0x434f660`/`0x434f790`/`0x434f910` `assets`, `0x44811d0` `risk`) and are tagged explicitly in `inventory.tsv` and `records.json`.
Static `E8` calls leaving the unified `exchange` set reach registered windows in 17 sibling components (`foundation: 2398`, `action-wire: 83`, `action-dispatch: 66`, `assets: 65`, `abci: 58`, `node-runtime: 57`, `orderbook: 41`, `dex-registry: 36`, `fees: 32`, `risk: 17`, `consensus: 15`, `evm: 9`, `transport: 5`, `l1-shared: 4`, `staking: 4`, `storage: 2`, `serialization: 1`) plus `989` distinct uncompared outbound callees (`total_function_windows` stays `null`).

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-exchange-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_exchange_mapped_inventory_115 -v
(cd research/work-items/RE-010-node115-exchange-mapped-inventory && sha256sum -c MANIFEST.sha256)
```
