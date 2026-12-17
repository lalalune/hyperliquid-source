# RE-012-i3921: Node #115 Info API 55-Variant Handler & 3-Crate Ownership Triage

- **Component ID:** `info-api` (Issue `#3921`)
- **Target release & SHA-256:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status:**
  - **Observations:** Exact FDE extents (`7` FDEs, `14,063 B`) in `work/index/node-115-fde.tsv`, 7 `.text`/`.rodata` anchors (`"/info"`, `"Web /info"`, `"not from localhost: "`, `"handle_request_rate_limiter"`, ``"`async fn` resumed after completion"``, ``"`async fn` resumed after panicking"``, `0x2e3fd79` `0.014s` sleep store), and caller/target provenance of the 3 RE-001 ownership-triage crates (`0x5c56b60`, `0x5c56920`, `0x4d6d170`, `0x502d0d0`).
  - **Inferences:** Clean-room `InfoApiServer` and `InfoStateSnapshot` 55-variant `/info` dispatcher in `src/info-api/src/handler.rs` and ownership retention verdicts below.
  - **Unresolved:** Full per-variant ABCI state read serialization for all 55 variants against live RocksDB/ABCI snapshots, Axum async runtime server wiring (handled by `src/hl-node`), and whole-component compiled-byte identity (`identity` remains `false`).
- **Scope included:** Static verification of 7 `#115` FDEs + 7 binary anchors + 3 crate ownership triage verdicts + 4 negative controls, clean-room Rust `InfoApiServer` in `src/info-api/src/handler.rs`, and adversarial/boundary tests in `src/info-api/tests/handler_and_variants.rs`.
- **Scope excluded:** Modifying `research/components.json` or `research/progress.json`, live HTTP serving, and proprietary binary execution.

## Ownership Triage Verdict (RE-001 3-Crate Note)

1. **`src/node115-json-string-scanner` (`0x5c56b60`, GOT `0x64e08f8`) -> KEEP in `foundation`:** Shared `serde_json` string scanner invoked across components (e.g. margin-mode reader `0x1e201f0`, `info-api`, `evm-rpc`, `action-wire`). Already imported cleanly as a dependency by `src/info-api`.
2. **`src/node115-json-error-position` (`0x5c56920`, `0x1d77b20`, `0x2cf8390`) -> KEEP in `foundation`:** Shared `serde_json` LF line/column error-position wrapper shared across all JSON readers. Already imported cleanly as a dependency by `src/info-api`.
3. **`src/node115-replica-response-json` (`0x4d6d170`, `0x502d0d0`) -> KEEP in `node-runtime`:** Serializes `replica_cmds` archive `resps` (`null`/`Hash`/`Full`) outside `info_server/src/*.rs`. Imported cleanly by `src/info-api` as a response-formatting dependency.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3921-info-api-handlers-and-ownership-115/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_info_api_i3921_handlers_and_ownership_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

## Results and limitations

- Verified FDEs: `7 / 7` (`14,063 B`).
- Verified binary anchors: `7 / 7`.
- Ownership triage verdicts: `3 / 3` binary-backed (`keep_in_foundation` ×2, `keep_in_node_runtime` ×1).
- Negative controls: `4 / 4` rejected as expected (`NC1`–`NC4`).
- Gate request: **none**.
