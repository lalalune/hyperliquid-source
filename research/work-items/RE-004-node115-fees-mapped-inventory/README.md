# RE-004 Node #115 Unified `fees` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `fees` (Issue #3913)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.rodata` literals/constants, instruction anchors, and static `E8` call edges. Supports the `fees` `mapped` gate only (`total_function_windows` for `identity` stays null pending uncompared outbound callee attribution).

## Purpose (Closes Verifier Audit #356 & Dec 11 `mapped` Gap)

The December 11 review rated `fees` `mapped` only `partially_supported` because the 32-FDE closure (`RE-004-node115-fees-closure`) relied on panic-`Location` references plus `0x3c154d0..0x3c1b378`, omitting:
1. All 5 explicitly cited non-panicking fee functions (`0x36a58d0` solvency, `0x36a1c20` `FeeSchedule::validate`, `0x44896f0` settlement, `0x2c2cb40` & `0x2c59480` volume gates) plus 17 additional non-panicking `fees`/`raw_vlm`/`scaled_vlm` FDEs cited in `src/node115-fees*`.
2. All **216** registered `fees` byte-windows (`fp-fees.json` + inline) covering serde/rmp/Debug and business-logic reconstructions.
3. All strictly `fees`-bracketed residual `.eh_frame` FDEs and static `E8` call-graph xrefs.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Legacy closure FDEs (`RE-004-node115-fees-closure`) | 32 |
| Registered `fees` byte-windows at snapshot | 216 |
| `src/node115-fees*` cited `#115` FDEs (incl. all 5 Dec 11 named non-panicking fns) | 52 |
| Strictly `fees`-bracketed residual `.eh_frame` FDEs | 22 |
| **Unified distinct `#115` `.eh_frame` FDEs** | **270** |
| **Unified `.text` span** | **173,292 B** |
| FDEs outside `0x3c154d0..0x3c1b378` | 255 |
| Verified `.rodata` literals / constants / instruction anchors | 4 / 4 / 12 |
| Static `E8` call edges internal to unified set | 41 |
| Distinct uncompared outbound `E8` callees | 68 |

## Outbound Call Graph

Static `E8` calls leaving the unified `fees` set reach registered windows in sibling components (`{"abci": 1, "action-dispatch": 15, "action-wire": 8, "assets": 4, "evm": 11, "evm-rpc": 2, "exchange": 4, "foundation": 554, "node-runtime": 3, "staking": 1}`).

## Reproduce & Verify

```sh
python3 research/work-items/RE-004-node115-fees-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_fees_mapped_inventory_115
```
