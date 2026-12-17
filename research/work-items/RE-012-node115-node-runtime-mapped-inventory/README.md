# RE-012 Node #115 Unified `node-runtime` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `node-runtime` (Issue #3927)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.rodata` jump/port/state tables, `.rodata` literals/anchors, instruction anchors, and static `E8` call edges. Supports the `node-runtime` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending uncompared outbound callee attribution and closing the 2 listener-bind extent mismatches).

## Purpose (Closes Dec 11 `mapped` Gap for `node-runtime`)

The December 11 review rated `node-runtime` `mapped` only `partially_supported` because the 99-FDE closure (`RE-012-node115-node-runtime-closure`) covered only panic-`Location`-referencing FDEs, omitting:
1. Non-panicking runtime-entry, CLI, startup, loop, gossip, stream-service, and visor-handoff FDEs (including C `main` `0x2cef8f0` + `lang_start` callbacks `0x292e230`/`0x292c5c0`/`0x2c7bb70`, `GossipConfigInner::Debug::fmt` `0x5656a20`, `GossipStatus` `0x5aabd20`/`0x2c7c740`/`0x5a2e380`, `NodePort` 7-port switch `0x5a5e290` & standalone listener polls `0x2a64130`/`0x2b905a0`, stream handlers `abci_stream`/`evm_kvs`/`nv_stream`/`stream_msg`, and visor handoff `artifact`/`visor_time_lock`).
2. All **495** registered `node-runtime` byte-windows (`fp-node-runtime.json` + shards) covering serde/rmp visitors, `Debug::fmt`, CLI validators, startup admission/output/path-join/sorted-admission, gossip reload, peer queue/response/sync, and restart delay/threshold.
3. All **208** `src/`-cited `#115` FDEs across the 15 `node-runtime` implementation crates (`src/hl-node`, `src/node-runtime`, `src/node115-*`) and authenticated scope anchors.
4. All **144** strictly `node-runtime`-bracketed residual `.eh_frame` FDEs and direct `E8` call-graph xrefs.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| Legacy closure FDEs (`RE-012-node115-node-runtime-closure`, 21/21 files, 342/342 Locations) | 99 |
| Registered `node-runtime` byte-windows at snapshot (incl. 2 extent-mismatch `0x2a64130`, `0x2b905a0`) | 495 |
| `src/`-cited `#115` FDEs + 23 authenticated Dec 11 scope entrypoints | 208 |
| Strictly `node-runtime`-bracketed residual `.eh_frame` FDEs | 144 |
| **Unified distinct `#115` `.eh_frame` FDEs** | **858** |
| **Unified `.text` span** | **1,146,287 B** |
| Non-closure FDEs (outside Location-only closure) | 759 |
| Verified `.rodata` literals/anchors / `.rodata` tables / instruction anchors | 26 / 4 / 14 |
| Static `E8` call edges internal to unified set | 414 |
| Distinct uncompared outbound `E8` callees | 1,002 |

## Cross-Component & Open Boundaries

- One closure FDE (`0x564a680`, citing `node/src/hl_node.rs`) is registered under `abci`; recorded explicitly under `cross_component_closure_fdes`.
- Two registered windows (`0x2a64130`, `0x2b905a0`, standalone `NodePort::listen` bind polls) remain `extent-mismatch` at this snapshot (`0` byte credit) and are recorded explicitly.
- Static `E8` calls leaving the unified `node-runtime` set reach registered windows in 20 sibling components (led by `foundation`: 1,989, `transport`: 271, `consensus`: 197, `storage`: 50, `abci`: 33, `assets`: 27, `evm`: 24, `action-dispatch`: 21, `exchange`: 21, `serialization`: 21).

## Reproduce & Verify

```sh
python3 research/work-items/RE-012-node115-node-runtime-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_node_runtime_mapped_inventory_115
```
