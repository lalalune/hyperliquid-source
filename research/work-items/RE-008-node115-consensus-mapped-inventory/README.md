# RE-008 Node #115 Unified `consensus` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `consensus` (Issue #3926)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `core::panic::Location` records, `.rodata` jump tables/string anchors, `.text` instruction anchors, and static `E8` call edges. Supports the `consensus` `mapped` gate only (`total_function_windows` for `identity` stays `null` pending uncompared outbound callee attribution).

## Purpose (Closes Dec 11 `review.json` `mapped` Gap)

The December 11 review rated `consensus` `mapped` only `partially_supported` because the legacy 68-FDE closure (`RE-008-node115-consensus-closure`) was anchored primarily on panic `Location` references and omitted:
1. All registered `consensus` byte-windows (now **625 windows / 209,706 B / 0 extent mismatches**, reconciling the Dec 11 finding that 247 of 249 registered consensus windows lay outside the 68-FDE set).
2. Non-panicking `consensus` functions (serde/rmp visitors, bincode signing payload encoders/decoders, Debug/expecting impls, drop glue, HotStuff helpers) cited across all **21** registered `implementation_paths` in `research/components.json` (also retiring the stale "19 paths" count).
3. Both 5-entry `.rodata` jump tables (`0x935c44` `jt_msg_size` and `0x935c58` `jt_msg_ser`) and all 8 `RE-008-node115-consensus-crate-map` signing/proposer core functions.
4. All strictly `consensus`-bracketed residual `.eh_frame` FDEs (`160` FDEs, `168,981 B`) and static `E8` call-graph xrefs.
5. Clean-checkout verification: `verify.py` parses `.eh_frame`, `.data.rel.ro`, `.rodata`, and `.text` directly from `artifacts/node/115/hl-node` with **zero dependency** on ignored `work/index/node-115-fde.tsv`.

## Unified Binary-Verified Inventory

| Metric | Count |
| --- | ---: |
| `node/src/consensus/*.rs` source files verified | 17 / 17 |
| `.data.rel.ro` `core::panic::Location` structs verified | 115 / 115 |
| Legacy closure FDEs (`54` Location + `27` business, unique) | 68 |
| Crate-map signing/proposer core FDEs | 8 |
| Core HotStuff/quorum/propose/vote/timeout/round/signing/heartbeat checks | 25 / 25 |
| Registered `consensus` byte-windows at snapshot (`0` extent mismatches) | 625 (`209,706 B`) |
| Registered `implementation_paths` verified on disk | 21 / 21 |
| Source-cited non-panicking `consensus` FDEs across 21 crates | 89 |
| Strictly `consensus`-bracketed residual `.eh_frame` FDEs | 160 (`168,981 B`) |
| **Unified distinct `#115` `.eh_frame` FDEs** | **850** |
| **Unified `.text` span** | **615,455 B** |
| Verified `.rodata` jump tables / string anchors / `.text` anchors | 2 (10 targets) / 5 / 6 |
| Static `E8` call edges internal to unified set | 475 |
| Distinct uncompared outbound `E8` callees | 489 |
| Negative corruption controls rejected | 6 / 6 |

## Outbound Call Graph

Static `E8` calls leaving the unified `consensus` set reach registered windows in sibling components (`{"abci": 8, "action-wire": 1, "bridge": 1, "dex-registry": 1, "evm": 33, "foundation": 1627, "info-api": 1, "l1-shared": 3, "node-runtime": 45, "serialization": 107, "storage": 13, "transport": 81}`) plus `489` distinct uncompared callees.

## Reproduce & Verify

```sh
cd research/work-items/RE-008-node115-consensus-mapped-inventory && sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-node115-consensus-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_consensus_mapped_inventory_115 -v
```
