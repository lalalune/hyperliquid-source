# RE-011: Unified Node #115 `bridge` Mapped Inventory

- Component: `bridge` (`l1/src/bridge2.rs`, `l1/src/bridge_request.rs`). Issue: #3917.
- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: static binary-backed inventory unification (observations vs inferences separated below). Does not flip
  `research/progress.json` gates; `total_function_windows_for_identity` stays `null`.

## Summary

`verify.py` parses `artifacts/node/115/hl-node` directly (`.eh_frame`, `.text`, `.rodata`, `.data.rel.ro`, `.rela.dyn`;
zero dependency on `work/index/`) and unifies all binary-backed `bridge` records into **365 distinct `.eh_frame` FDEs
(`311,429 B`, `359` outside the panic-`Location` set)**:

1. **Dec 11 Closure (`RE-011-node115-bridge-closure`):** all **31/31** FDEs (`6` `Location`-referencing + `25` companion
   business FDEs; **29/31** are now byte-matched & registered in `bridge`, `0` in other components; only the twin stats
   functions `0x5afedf0`/`0x5aff7c0` remain unregistered).
   - Direct ELF verification confirms **2/2** `.rodata` `l1/src/bridge*.rs` strings (`0x43e33a`, `0x43e34c`), **7/7**
     `.data.rel.ro` `core::panic::Location` structs via `.rela.dyn`, **6/6** `Location`-referencing FDEs in `.text`,
     **8/8** `.rodata` jump-table arms at `0x7d3708` (`BridgeRequest` dispatcher `0x4526230`), **16/16** `.rodata`
     literals, **15/15** `Bridge2` schema field names, and **7/7** `.text` instruction anchors.
2. **Live Registered `bridge` Byte-Windows:** all **290/290** registered `node115` `bridge` windows (`190,171 B`, **0**
   extent mismatches against `.eh_frame`).
3. **Non-Panicking `bridge2.rs` / `bridge_request.rs` Entrypoints & Source-Cited FDEs:** all **28/28** explicitly
   enumerated non-panicking entrypoints (deposit/withdrawal/validator-set state machine `0x44d6400`, `0x44d6680`,
   `0x44d69f0`, `0x44d7210`, `0x44d7860`, `0x3688f90`, `0x368a570`, tracker vote inserts `0x368b9d0`/`0x368c5b0`/
   `0x368d380`/`0x368e2e0`, range & quorum checks `0x364cc80`/`0x422e0f0`, open-vote counters `0x4351f60`/`0x4352850`/
   `0x4352bd0`/`0x4353290`, all 8 `BridgeRequest` ABI encoders & contract registry) plus **77** `bridge`-owned FDEs cited
   across all **6/6** `implementation_paths` in `research/components.json`.
   - **Zero-inflation boundary exclusion:** **31** additional FDEs cited in `src/` that are registered in sibling
     components (`foundation`, `action-wire`, `action-dispatch`, `staking` incl. `0x36c7b30`, `node-runtime`,
     `dex-registry`, `constants`, `abci`) are recorded separately in `excluded_cross_component_src_refs` and excluded
     from the `bridge`-owned count.
4. **Bracketed Residual Reconciliation & Call Graph:**
   - All **9/9** historical `readiness.json` (`RE-001-node115-fde-residual-ledger/residual.tsv`) `first-party:bridge`
     bracketed residuals are reconciled (`1/9` `0x44d7f10` now byte-matched & registered in `bridge`; `8/9` remaining
     serde/deserializer/serializer neighbours `0x2862730..0x29a0675` included in the unified residual set).
   - All **28** current strictly `bridge`-bracketed uncompared residual `.eh_frame` FDEs (`29,100 B`) are enumerated.
   - Static `E8` call-graph scan: **180** internal `E8` edges, outbound edges to **13** registered sibling components,
     and **160** distinct uncompared outbound callees.

## Observations vs. Inferences & Open Unknowns

- **Observations (binary-backed):** ELF SHA-256, `.eh_frame` FDE extents, `.rodata` source strings/literals/jump-table
  arms, `.data.rel.ro` `Location` structs via `.rela.dyn`, `.text` `LEA` xrefs and instruction anchors, and static `E8`
  call edges.
- **Inferences:** Rust function names, module attribution of non-panicking helpers, and same-neighbour bracketing of the
  28 uncompared residual FDEs.
- **Open unknowns (blocks `identity`, not `mapped`):** The 160 uncompared outbound callees and mixed/dependency-bracketed
  FDEs remain unattributed across the whole binary, so `total_function_windows_for_identity` remains `null`.

## Verification

Change types: non-ui

Proof of change:

```sh
python3 research/work-items/RE-011-node115-bridge-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_bridge_mapped_inventory_115
python3 tools/verify_packets.py
```

`verify.py --self-test` rejects **6/6** negative corruption controls (`NC1_corrupted_fde_end`,
`NC2_unknown_va_outside_eh_frame`, `NC3_tampered_jump_table_arm`, `NC4_tampered_panic_location`,
`NC5_dropped_nonpanic_bridge2_entrypoint`, `NC6_inventory_tsv_sha256_mismatch`). Runtime log: [offline.log](offline.log).
