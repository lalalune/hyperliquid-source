# RE-002: drop glue of jsonrpsee `ResponsePayload<FeeHistory>` (0x22fb1b0, 317 B)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency window (`rust-core` drop glue of published-crate types); the owner table attributes the function to
`jsonrpsee_core` (both callers are dependency code). No first-party credit, no gate change.

## Observations

- `harness/` (Cargo, `jsonrpsee-types =0.24.7`, `alloy-rpc-types-eth =2.1.1`, `tikv-jemallocator =0.6.0`,
  release profile with `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, rustc 1.95.0, `--locked`)
  compiles `core::ptr::drop_in_place<jsonrpsee_types::response::ResponsePayload<alloy_rpc_types_eth::fee::FeeHistory>>`
  to 317 B. All 289 non-relocation bytes equal the target; the 7 relocation fields are the GOT slot of
  `_rjem_sdallocx` (`offline.log`).
- No other FDE in #115 has this masked shape.
- Negative controls in `offline.log`: the body against the other ResponsePayload drop caller 0x22f9780 (length
  differs), and a body with one flipped byte (rejected).

## Limits

- The lockfile resolves the transitive alloy crates to the newest releases in the cache; the drop glue only
  depends on the `FeeHistory` and `ResponsePayload` layouts. The crates were fetched from crates.io once; the
  build itself is `--offline --locked`.
- The body is unlinked; the GOT operands are read from #115 and checked, not placed.

## Reproduce

    (cd research/work-items/RE-002-node115-jsonrpsee-feehistory-drop && sha256sum -c MANIFEST.sha256)
    python3 -B research/work-items/RE-002-node115-jsonrpsee-feehistory-drop/rebuild.py --check
    python3 -B research/work-items/RE-002-node115-jsonrpsee-feehistory-drop/rebuild.py --rebuild
    python3 -B research/work-items/RE-002-node115-jsonrpsee-feehistory-drop/rebuild.py --negatives
