# RE-010 Node #115 Unified `action-dispatch` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-dispatch` (Issue #3924)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.rodata` jump-table bytes, and static `E8` call edges; inference for action arm names inherited from `RE-010-node115-dispatch-switches`. Supports the `action-dispatch` `mapped` gate only (`total_function_windows` for `identity` stays null pending downstream callee ownership split).

## Purpose (Closes Verifier Audit #356 & Dec 11 `mapped` Gap)

The December 11 review rated `action-dispatch` `mapped` only `partially_supported` because the 105-FDE skeleton (`RE-010-node115-action-dispatch-closure`) omitted:
1. All **462** additional wrapper, handler, caller, and admission FDEs across the three compiled dispatch copies (`central`, `timed`, `recording`) later enumerated by `RE-010-node115-action-entry-inventory` (`1d8f758406`, 565 total FDEs / 773,777 B).
2. All additional `#115` functions registered under `action-dispatch` in `research/byte-windows/` (including `Action` 92-variant RMP/JSON `visit_str` `0x2ba1af0`, `ShortActionTag` 114-variant `visit_str`, `PerpDeploy` `visit_str`, `DelayedActionTracker`/`ActionDispatchResult` serializers, validators, and limit setters).

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Closure skeleton FDEs (`RE-010-node115-action-dispatch-closure`) | 105 |
| Three-router entry FDEs (`RE-010-node115-action-entry-inventory`: central + timed + recording) | 565 |
| Registered `action-dispatch` byte-windows at snapshot | 439 |
| **Unified distinct `#115` `.eh_frame` FDEs** | **722** |
| **Unified `.text` span** | **859,606 B** |
| Registered outside skeleton & 3-router (visitors, serializers, validators, helpers) | 155 |
| Three-router FDEs not yet byte-compared | 283 |
| Verified `.rodata` jump tables (`0x609f00`, `0x60a080`, `0x60a360`, `0x79afb0`, `0x927b08`) | 5 |
| Static `E8` call edges internal to unified set | 2882 |
| Distinct uncompared outbound `E8` callees | 364 |

## Outbound Call Graph (Downstream Domain Boundary)

Static `E8` calls leaving the unified `action-dispatch` set reach registered windows in downstream domain components (`{"abci": 2, "action-wire": 12, "assets": 16, "bridge": 4, "consensus": 2, "dex-registry": 12, "evm": 4, "exchange": 15, "fees": 17, "foundation": 447, "l1-shared": 6, "node-runtime": 3, "orderbook": 9}`). Action handlers dispatch into domain logic (`staking`, `bridge`, `orderbook`, `risk`, `exchange`, `vaults`, `dex-registry`, `action-wire`, `foundation`, `vendored-crates`), so `total_function_windows` for `identity` remains `null`.

## Reproduce & Verify

```sh
python3 research/work-items/RE-010-node115-action-dispatch-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_action_dispatch_mapped_inventory_115
```

## Attribution update (2026-12-17)

28 decoder and serializer windows of action payload types that this snapshot lists (`Action`, `ShortActionTag`, `SetReferrerAction`,
`SetDisplayNameAction`, `DelayedActionTracker`, `DelayedActionStatus`) are now registered for `action-wire`, whose patterns in
`research/components.json` cover `l1/action/*` and `l1/action_delayer.rs`. The recorded counts keep the older attribution.
