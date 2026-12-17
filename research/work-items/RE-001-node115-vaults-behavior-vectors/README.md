# RE-001 Node #115 `vaults` behavior vectors (#3925)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `vaults`. Supports the `behavior` gate for the routines listed below only; no gate is flipped here.
- **Method:** `verify.py` interprets each authenticated `.eh_frame` FDE with `tools/x86_115.py` (the captured node is never executed), writes rows to `src/vaults/tests/*.tsv`, and runs byte-patch mutation controls. Offline Rust integration tests in `src/vaults/tests/*_115.rs` replay every row against the independently authored Rust in `src/vaults`.

## Sections

| Routine | FDE | Rows | Reachable insns executed | Mutation controls | Rust replay test |
| --- | --- | ---: | --- | ---: | --- |
| `vault::checked_ratio` | `0x14ca350..0x14ca3e4` | 3,121 | 38/38 (100%) | 9/9 | `src/vaults/tests/checked_ratio_115.rs` |
| `Vault::new` | `0x44ae320..0x44ae805` | 189 | 233/233 (100%; 4 unwind pad insns `0x44ae7e7..0x44ae805` excluded) | 10/10 | `src/vaults/tests/vault_new_115.rs` |

### `checked_ratio` (`0x14ca350`)

- **Observation:** returns `rax` = 0/1 and the quotient in `xmm0`. Inputs whose absolute bit pattern exceeds `0x7fefffffffffffff` (NaN, ±inf) are rejected. A numerator in `(-1e-15, 0)` is clamped to `+0.0` (`0x458fa0` = `-1e-15`); any other negative numerator is rejected. A denominator below `1e-15` (`0x459ba0`) is rejected. The quotient is accepted only when its absolute bits are below `0x7ff0000000000000`.
- **Rust:** `vaults::checked_ratio` reproduces all 3,121 rows bit-for-bit (`780` accepted, `2,341` rejected).

### `Vault::new` (`0x44ae320`)

- **Observation:** validates `initial_usd` (`>= 0xccccccccccccccc` -> tag `0x154` with payload; `< 100_000_000` -> `0x01`), `name.len()` (`> 100` -> `0x158` with payload; `< 3` -> `0x03`; `> 50` -> `0x04`), `description.len()` (`> 250` -> `0x158` with payload; `<= 9` -> `0x05`), freeing non-zero-capacity string buffers via `__rust_dealloc` (`0x64df4a0` -> `0x635de30`). On valid input it initializes `Vault` with `lockup_seconds` from `.rodata` `0x454110` (`86400.0` if `chain_id == 3`, else `20.0`), `leader_commission` (`0.0` if `zero_comm != 0`, else `0.1` from `0x4593e0`), `relationship_tag = zero_comm`, `flags = 0x100`, and invokes `deposit_move_core` (`0x64e7bb0` -> `0x44ae810`) with `is_deposit = 1`. On deposit `Err` (`0x8000000000000019` sentinel) it drops the `Vault` (`0x44e0b60`) and returns `Err`; on deposit `Ok` it drops `DepositOutput` (`0x44e1250`), copies `0xb8` bytes via `memcpy` (`0x64df508`), and returns `Ok`.
- **Rust:** `vaults::lifecycle::validate_new_vault` reproduces all 189 rows (`checked = 189`).

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-vectors/verify.py
python3 -m unittest tests.test_vaults_behavior_vectors_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml
```
