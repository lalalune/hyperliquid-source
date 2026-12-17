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
| `Vault::distribute` | `0x44a97b0..0x44aad40` | 61 | 535/1,130 (47.3%) | 10/10 | `src/vaults/tests/distribute_115.rs` |
| `Vault::max_withdrawable` | `0x44abfb0..0x44ac60e` | 134 | 147/382 (+75 in real callee `0x45578e0`; VecDeque lookup + leader/follower cap + perps clamp) | 7/7 | `src/vaults/tests/max_withdrawable_115.rs` |
| `PROTECTED_VAULT_SET_A` (liquidator neg-equity exemption) | `0x421a3c0..0x421a51b` | 58 | 66/66 (100%) | 7/7 | `src/vaults/tests/protected_vault_sets_115.rs` |
| `PROTECTED_VAULT_SET_B` (HLP/liquidator 5%-floor exemption) | `0x421a520..0x421a67b` | 58 | 66/66 (100%) | 7/7 | `src/vaults/tests/protected_vault_sets_115.rs` |

Total: **3,847 live-interpreted `#115` rows** across **7 FDEs** (`62/62` single-byte `.text` mutation controls bite), replayed offline against `src/vaults`.

### Highlights & Liquidation Interaction

- **`checked_ratio` (`0x14ca350`):** 3,121 rows bit-for-bit against `vaults::checked_ratio` (NaN/inf, `(-1e-15, 0) -> 0` clamp, `denominator < 1e-15`, quotient finiteness).
- **`Vault::new` (`0x44ae320`):** 189 rows covering all 7 ordered validation gates, mainnet/non-mainnet lockup table (`0x454110`), commission default (`0x4593e0`), and deposit `Ok`/`Err` drop cleanup against `vaults::lifecycle::validate_new_vault`.
- **`Vault::share_split_settlement` (`0x44af2f0` + real `0x45578e0`):** 226 rows across all 5 outcomes (`Settled`, `None`, `InsufficientLiquidBalance`, `NegativeUnitsPanic`, `MissingAfterApplyPanic`) against `vaults::split::execute_vault_split`.
- **`Vault::distribute` (`0x44a97b0`):** 61 rows covering all 4 rejection tags (`0x13`, `0x12`, `0x14`, `0x34`), per-follower profit-share commission, unsigned-borrow basis saturation, non-positive warning, vault/leader residual settlement, and negative-basis partial-update panic against `vaults::distribute::distribute_vault`.
- **`Vault::max_withdrawable` (`0x44abfb0` + real `0x45578e0`):** 134 rows covering absent user, follower vs leader (`max($100, follower_equity * 0.05/0.95)` reserve), non-finite product clamp, and perps withdrawable cap (`0x3beb980`) against `vaults::lifecycle::max_withdrawable_for_user`.
- **Liquidation / Protocol Vault Sets (`0x421a3c0`, `0x421a520`):** 116 rows (all 16 protocol/HLP/liquidator vault addresses + 1-bit flips in every byte `0..19` + boundaries) proving `PROTECTED_VAULT_SET_A` (exempt from negative-equity rejection `0x09`) and `PROTECTED_VAULT_SET_B` (exempt from 5% leader-share floor `0x02`) bit-for-bit against `vaults::deposit`.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-vectors/verify.py
python3 -m unittest tests.test_vaults_behavior_vectors_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml
```
