# RE-008 Node #115 Unified `staking` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `staking` (Issue #3928)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `core::panic::Location` records, `.rodata` domain tables/anchors, `.text` instruction anchors, and static `E8` call edges. Supports the `staking` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending uncompared outbound callee attribution).

## Purpose (Closes Dec 11 `mapped` Audit & Skeptic Counter-Evidence)

The December 11 review rated `staking` `mapped` only `partially_supported` because the legacy 45-FDE closure (`RE-008-node115-staking-closure`) relied on panic-`Location` xrefs plus 38 manually selected business FDEs and left the contiguous `c_staking` code region `0x3c33000..0x3c40000` unaudited (citing 7 specific unclassified FDEs: `0x3c36ba0`, `0x3c374e0`, `0x3c37ae0`, `0x3c3ae00`, `0x3c3b2b0`, `0x3c3cfc0`, `0x3c3d240`), with no static `E8` call-graph summary and no reconciliation against all registered `staking` byte-windows or all 11 `implementation_paths`.

This packet resolves every one of those objections directly against `artifacts/node/115/hl-node`:
1. Unifies all **45** legacy closure + governance FDEs (`RE-008-node115-staking-closure` + `RE-008-node115-staking-governance-and-requirements`), explicitly documenting the **8** cross-component shared FDEs registered under `exchange` (`0x235a050`, `0x294ceb0`, `0x2c77640`, `0x543ef80`, `0x543ffc0`, `0x5b7a610`, `0x5b9c890`) and `action-wire` (`0x36c2030`), plus the **3** extended `l1/src/action/vote_global.rs` dispatch FDEs (`0x28cd7a0`, `0x538cd30`, `0x5397b50`).
2. Reconciles all **532** live registered `staking` byte-windows (`fp-staking.json` + inline) and all **70** `src/` cited `#115` FDEs across all **11** registered `staking` `implementation_paths` in `research/components.json` (including `node115-link-staking-logical-state`, while `node115-validator-snapshot-publication` and `node115-cli-validators` belong to sibling components as confirmed in the Dec 11 skeptic check).
3. Explicitly audits **45/45** contiguous `.eh_frame` FDEs in `0x3c33000..0x3c40000`: **39** staking-owned FDEs (including all **7/7** Dec 11 skeptic-cited FDEs: `0x3c36ba0` called by `0x3c3d480` validator lifecycle, `0x3c37ae0` called by `0x422abf0` reward distribution, plus `0x3c374e0`, `0x3c3ae00`, `0x3c3b2b0`, `0x3c3cfc0`, `0x3c3d240`) and **6** sibling-owned FDEs (`0x3c330c0`/`0x3c33150` `action-wire`; `0x3c33420`/`0x3c334a0`/`0x3c38a00`/`0x3c39730` `foundation`).
4. Includes all **34** strictly `staking`-bracketed residual `.eh_frame` FDEs and computes the full static `E8` call-graph summary across all **632** unified FDEs.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Legacy closure + governance FDEs | 45 |
| Registered `staking` byte-windows at snapshot | 532 |
| `implementation_paths` (11 crates) cited `#115` FDEs | 70 |
| `c_staking` CGU `0x3c33000..0x3c40000` staking-owned FDEs (of 45 total; 6 sibling) | 39 |
| Strictly `staking`-bracketed residual `.eh_frame` FDEs | 34 |
| **Unified distinct `#115` `.eh_frame` FDEs** | **632** |
| **Unified `.text` span** | **864,674 B** |
| Verified `.data.rel.ro` `Location` structs | 12 / 12 |
| Verified `.rodata` `f64` anchors / `.text` instruction anchors | 6 / 6 |
| Verified `.rodata` domain tables (`stake_requirement` 4x4, lockup 4x`f64` `0x4578a0`, 92-entry admission class `0x79dd60`) | 3 / 3 |
| Static `E8` call edges internal to unified set | 120 |
| Distinct uncompared outbound `E8` callees | 282 |

## Outbound Call Graph

Static `E8` calls leaving the unified `staking` set reach registered windows in sibling components (`{"abci": 1, "action-dispatch": 20, "action-wire": 76, "assets": 1, "bridge": 13, "consensus": 10, "dex-registry": 11, "evm": 5, "exchange": 9, "foundation": 1866, "l1-shared": 1, "orderbook": 5, "risk": 4, "serialization": 4}`).

## Reproduce & Verify

```sh
python3 research/work-items/RE-008-node115-staking-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_staking_mapped_inventory_115
```
