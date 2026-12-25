# Provenance and Change List — `z_forks/reth-rpc-eth-types`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `reth-rpc-eth-types` (`reth` `v2.3.0` / `v2.4.1` era).
- **Upstream license:** `MIT OR Apache-2.0` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT OR Apache-2.0`, depending only on the workspace crate `node115-fee-history-reward` (zero external crates.io dependencies, `#![forbid(unsafe_code)]`).
- **Verified `#115` FDE coverage (`3/3` Location-FDEs matched, `9,598/9,598 B` relocation-qualified):**
  - `0x171f7e0..0x171fb30` (`src/utils.rs:19:13`): matched by the independent RE-002-i11388-receipt-assembler harness. This crate has a semantic projection only.
  - `0x2355610..0x23558f1` (`src/fee_history.rs:34`, reward-row constructor): matched and semantically verified in `research/work-items/RE-001-node115-fee-history-reward-construction` and `research/work-items/RE-011-node115-fee-history-reward-source`.
  - `0x2a1fd20..0x2a21c6d` (`src/fee_history.rs:68:13, 70:43`, inlined in the `eth_feeHistory` handler poll): matched by the harness of `research/work-items/RE-011-node115-evm-rpc-identity-batch-19`.
- **Change list vs upstream `reth v2.3.0 / v2.4.1`:**
  1. Strips the async `FeeHistoryCache` (~270 lines) from `src/fee_history.rs`, retaining synchronous `calculate_reward_percentiles_for_block` (`+5` lines delta) and `FeeHistoryEntry`.
  2. Reconstructs receipt preparation including recovery failure. The Location at `src/utils.rs:19:13` identifies checked log accumulation. The separate envelope classifier has no proven placement here.
  3. Delegates reward-row construction and ordered percentile selection to `node115-fee-history-reward` (`src/node115-fee-history-reward`) with zero external crates.io dependencies.
- **Limits of this crate:** all three Location-FDEs are matched in `zforks_audit.json`, but two of them by packet harnesses with sized boundary types. Building this crate does not reproduce `0x171f7e0` or `0x2a1fd20`.
