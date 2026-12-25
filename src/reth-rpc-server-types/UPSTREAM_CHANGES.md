# Provenance and Change List — `z_forks/reth-rpc-server-types`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `reth-rpc-server-types` (`reth` `v2.3.0` / `v2.4.1` era).
- **Upstream license:** `MIT OR Apache-2.0` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT OR Apache-2.0` with zero external crates.io dependencies.
- **Verified `#115` FDE coverage (`1/1`, `301/301 B`):**
  - `0x5bda990..0x5bdaabd` (`301 B`, relocation-qualified match `node115-zforks-w5-5bda990` in `research/work-items/RE-002-i3929-zforks-byte-matches-wave5`): `rpc_err` (`src/result.rs:143:18`, `-7` lines vs upstream `150:18`, preserving `"serializing String can't fail"` at `0x9418a3`).
- **Change list vs upstream `reth v2.3.0 / v2.4.1`:**
  1. Preserves `rpc_err(code, msg, data)` hex-encoding optional revert/error data with `0x` prefix and serializing to a JSON raw value with `.expect("serializing String can't fail")` (`0x5bda990`, `src/result.rs:143:18`, -7 lines trimmed above it).
  2. Provides standard JSON-RPC 2.0 error constructors (`internal_rpc_err`, `invalid_params_rpc_err`, `method_not_found_rpc_err`, `to_rpc_result`) without external `jsonrpsee`/`serde_json` dependency coupling so the crate builds offline with zero external lockfile sources.
