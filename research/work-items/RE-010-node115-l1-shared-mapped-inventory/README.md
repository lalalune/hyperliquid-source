# RE-010 Node #115 Unified `l1-shared` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `l1-shared` (Issue #3914)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.rela.dyn`-resolved `.data.rel.ro` `Location` structs, `.rodata` literals/constants, instruction anchors, exhaustive `l1/src/*.rs` binary string partition, and static `E8` call edges. Supports the `l1-shared` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending attribution of the 179 distinct uncompared outbound `E8` callees).

## Purpose (Closes Dec 11 `mapped` Review Gaps for `l1-shared`)

The December 11 review rated `l1-shared` `mapped` only `partially_supported` because the 53-FDE closure (`RE-010-node115-l1-shared-closure`) relied on a panic-`Location` scan plus 14 curated business FDEs, leaving two gaps:
1. Non-panicking and inlined `l1-shared` helpers (e.g. `chain_ext` tag-3 wrapper/initializers `0x46f40b0`/`0x46e7ec0`/`0x46e8b90`, `decimal_scaler` amount wrappers `0x46aa250`/`0x274b760`/`0x57c70c0`/`0x5a00b00`/`0x5a00cc0`, `event_context_id` `0x421dc00`, `slice20_equal` `0x5436860`, `agent_tracker` sweep/cleanup/deserialize `0x3be7fc0`/`0x3be8660`/`0x1ed1180`, `token_id` helper `0x3c453f0`) and the exhaustive partition of all observed `l1/src/*.rs` paths in `#115` were not reconciled into a unified `.eh_frame` / call-graph inventory.
2. All 5 sibling micro-crates (`node115-agent-erase-state`, `node115-event-context-id`, `node115-nonce-key-decode`, `node115-slice20-equal`, `node115-token-id`) did not have their owned FDEs, cross-component callees, and excluded external callers mapped into the `l1-shared` FDE inventory.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Observed `l1/src/*.rs` paths in `#115` partitioned cleanly (`69` domain + `8` `l1-shared`, `0` uncategorized) | 77 |
| Legacy closure FDEs (`RE-010-node115-l1-shared-closure`; `30` now registered in `l1-shared`, `1` in `foundation`) | 53 |
| Live registered `l1-shared` byte-windows at snapshot (`fp-l1-shared.json` + inline, `0` extent mismatches) | 135 (`45,827 B`) |
| `src/` cited helper FDEs across all 6/6 `l1-shared` crates (incl. 14/14 non-panicking core helpers) | 64 |
| Strictly `l1-shared`-bracketed uncompared residual `.eh_frame` FDEs | 39 (`49,311 B`) |
| **Unified distinct `#115` `.eh_frame` FDEs** | **229** |
| **Unified `.text` span** | **267,474 B** |
| Verified `.data.rel.ro` `Location` structs / `.rodata` literals / constants / instruction anchors | 13 / 4 / 5 / 11 |
| Excluded external caller FDEs (async future + spot-deploy charge callers, zero inflation) | 5 |
| Static `E8` call edges internal to unified set | 54 |
| Distinct uncompared outbound `E8` callees | 179 |

## Crate-to-FDE Scope Mapping (All 6/6 `l1-shared` Crates)

- `src/l1-shared`: 35 owned FDEs, cross-component callees in `assets` (`0x2891af0`, `0x3be28a0`, `0x3c4b1a0`, `0x434f660`) and `foundation` (`0x160b3a0`, `0x160bcd0`, `0x5c43c60`, `0x63efe40`), 2 excluded external async callers (`0x2aeaef0`, `0x2cb6500`).
- `src/node115-agent-erase-state`: 6 owned FDEs (`0x2a8ccc0`, `0x2c75620`, `0x3be79a0`, `0x3be7fc0`, `0x3be8660`, `0x46f3fc0`), 1 cross-component callee in `exchange` (`0x2c766e0`).
- `src/node115-event-context-id`: 1 owned FDE (`0x421dc00`), 3 excluded external `spot_deploy` charge callers (`0x2c57090`, `0x55cbcc0`, `0x55cc610`).
- `src/node115-nonce-key-decode`: 9 owned FDEs (`0x1ddf3b0`, `0x1e2e860`, `0x1e30f40`, `0x1e3c060`, `0x1ed1180`, `0x1f53530`, `0x2923da0`, `0x2b54560`, `0x2b56ae0`), 10 cross-component `foundation` callees.
- `src/node115-slice20-equal`: 8 owned FDEs (`0x4da6910`, `0x4dd0ad0`, `0x4e079e0`, `0x4e55ff0`, `0x5373ab0`, `0x5378220`, `0x57d5580`, `0x57fa7e0`, plus leaf `0x5436860` registered in `l1-shared`), 4 cross-component callees (`action-wire`, `foundation`).
- `src/node115-token-id`: 6 owned FDEs (`0x38d2ce0`, `0x3c453f0`, `0x3c48b40`, `0x3d517e0`, `0x3f19f10`, `0x41d4b30`), 5 cross-component `foundation` callees.

## Outbound Call Graph

Static `E8` calls leaving the unified `l1-shared` set reach registered windows in sibling components (`{"abci": 4, "action-dispatch": 7, "action-wire": 13, "assets": 6, "bridge": 20, "consensus": 1, "fees": 2, "foundation": 669, "node-runtime": 8, "staking": 3}`) plus 179 distinct uncompared outbound callees.

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-l1-shared-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_l1_shared_mapped_inventory_115 -v
```
