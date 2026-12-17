# RE-001 Node #115 `vaults` behavior vectors (#3925)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `vaults`. Supports the `behavior` gate for the routines listed below only; no gate is flipped here.
- **Method:** `verify.py` interprets each authenticated `.eh_frame` FDE directly from `artifacts/node/115/hl-node` using `tools/x86_115.py` / `tools/vault_split_body115.py` (the captured node is never executed), writes rows to `src/vaults/tests/*.tsv`, and runs byte-patch mutation controls. Offline Rust integration tests in `src/vaults/tests/*_115.rs` replay every row against the independently authored Rust in `src/vaults`.

## Sections

| Routine | FDE | Rows | Reachable insns executed | Mutation controls | Rust replay test |
| --- | --- | ---: | --- | ---: | --- |
| `vault::checked_ratio` | `0x14ca350..0x14ca3e4` | 3,121 | 38/38 (100%) | 9/9 | `src/vaults/tests/checked_ratio_115.rs` |
| `Vault::new` | `0x44ae320..0x44ae805` | 189 | 233/233 (100%; 4 unwind pad insns excluded) | 10/10 | `src/vaults/tests/vault_new_115.rs` |
| `Vault::share_split_settlement` | `0x44af2f0..0x44b04b6` | 226 | 905/954 (94.9%) | 12/12 | `src/vaults/tests/share_split_115.rs` |
| `Vault::distribute` | `0x44a97b0..0x44aad40` | 61 | 535/1,130 (47.3%; child-vault B-tree walk tested in `RE-010-node115-vault-equity-walk` and B-tree delta-map path unexercised) | 10/10 | `src/vaults/tests/distribute_115.rs` |

### `checked_ratio` (`0x14ca350`)

- **Observation:** returns `rax` = 0/1 and the quotient in `xmm0`. Rejects non-finite inputs, negative numerators `<= -1e-15`, denominators `< 1e-15`, and non-finite quotients; clamps numerators in `(-1e-15, 0)` to `+0.0`.
- **Rust:** `vaults::checked_ratio` reproduces all 3,121 rows bit-for-bit (`780` accepted, `2,341` rejected).

### `Vault::new` (`0x44ae320`)

- **Observation:** enforces ordered validation (`>= 0xccccccccccccccc` -> `0x154`, `< 100_000_000` -> `0x01`, `name.len() > 100` -> `0x158`, `< 3` -> `0x03`, `> 50` -> `0x04`, `desc.len() > 250` -> `0x158`, `<= 9` -> `0x05`), sets `lockup_seconds` (`86400.0` on chain 3 else `20.0`), `leader_commission` (`0.0` if flag set else `0.1`), `relationship_tag`, `flags = 0x100`, and delegates to `deposit_move_core` (`0x44ae810`) with drop cleanup on either branch.
- **Rust:** `vaults::lifecycle::validate_new_vault` reproduces all 189 rows (`ok`, validation `Err`, and deposit `Err` branches).

### `Vault::share_split_settlement` (`0x44af2f0`)

- **Observation:** interprets the real `#115` bytes of `0x44af2f0..0x44b04b6` and `0x45578e0` (`VecDeque::binary_search`) across 226 named and generated cases spanning `Settled` (`93`), `None` (`116`), `InsufficientLiquidBalance` (`7`), `NegativeUnitsPanic` (`5`), and `MissingAfterApplyPanic` (`5`).
- **Rust:** `vaults::split::execute_vault_split` reproduces all 226 rows bit-for-bit in outcome, final counter, mutated follower entries, receipt floats/integers, debit spend, and negative apply delta.

### `Vault::distribute` (`0x44a97b0`)

- **Observation:** interprets the real `#115` bytes of `0x44a97b0..0x44aad40` across 61 cases covering all four rejection gates (`0x13` below `$10` min, `0x12` exceeding `max_distributable` / non-positive equity / zero close-all, `0x14` close-all balance mismatch, `0x34` insufficient withdrawable balance), per-follower profit-share commission and unsigned-borrow basis saturation, non-positive user ledger warning (`0x64df6e8`), positive/zero/negative residual settlement between vault and leader, and negative `vault_entry_usd` panic with partial prior-follower retention.
- **Rust:** `vaults::distribute::distribute_vault` reproduces all 61 rows bit-for-bit (`ok`, `rejected`, and `panic` with earlier-follower state preservation).

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-vectors/verify.py
python3 -m unittest tests.test_vaults_behavior_vectors_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml
```
