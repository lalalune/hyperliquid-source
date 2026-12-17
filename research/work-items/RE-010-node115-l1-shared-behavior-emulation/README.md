# RE-010 Node #115 `l1-shared` Differential Behavior Emulation

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `l1-shared` (Issue #3914)
- **Method:** Live offline x86-64 machine-code interpretation via `tools/x86_115.py` (the captured binary is never executed; its bytes are read as data after SHA-256 verification).

## Purpose (Closes Dec 11 `behavior` Review Gaps for `l1-shared`)

Replaces purely static/self-derived checks with **255 live emulated `#115` machine-code differential vectors** across **14 `#115` `l1-shared` functions** (plus their real `#115` callees `0x4551530` binary search, `0x5c442f0..0x5c46bb0` `rust_decimal`, `0x38d3100` `l1/utils::rmp_keccak256`, `0x44e6af0` ABI encoder, and `0x5cda910`/`0x5cdad40` Keccak-256), replayed directly in offline Rust integration tests across `src/l1-shared`, `src/node115-slice20-equal`, and `src/node115-event-context-id`, alongside empty-`CARGO_HOME` offline test verification of all 6/6 `l1-shared` crates (`0` `crates.io` registry deps).

## Emulated `#115` Function Coverage (`255` Vectors)

| `#115` Function(s) | Vectors | Rust Target Replaying `vectors.tsv` |
| --- | ---: | --- |
| `0x5436860` (`slice20_equal`) | 33 | `src/node115-slice20-equal/tests/behavior_emulation_115.rs` (`records_equal`) |
| `0x46f3fc0` (`chain_ext_config`) & `0x46f40b0` (`chain_ext_tag3_wrap`) + cold `Once` | 12 | `src/l1-shared/tests/behavior_emulation_115.rs` (`chain_addresses`, `chain_wrapper_addresses`) |
| `0x38bcb80` (`hyperliquidity::funding_cost`) | 22 | `src/l1-shared/tests/behavior_emulation_115.rs` (`funding_cost`) |
| `0x38bcaa0` (`hyperliquidity::market_cap_band`) + cold `Once` | 26 | `src/l1-shared/tests/behavior_emulation_115.rs` (`market_cap_in_band`) |
| `0x3be2a50` (`hyperliquidity::price_tick`) | 28 | `src/l1-shared/tests/behavior_emulation_115.rs` (`price_tick`) |
| `0x421a520` / `0x421a3c0` / `0x4228310` (`nonce_set` 19 expanded addresses + bit-flips) | 44 | `src/l1-shared/tests/behavior_emulation_115.rs` (`has_expanded_window`) |
| `0x4228080` (`nonce_set::check` + live `0x4551530` binary search & calendar date) | 30 | `src/l1-shared/tests/behavior_emulation_115.rs` (`NonceRing::check`, `clock_to_unix_millis`) |
| `0x421e9d0` (`decimal_scaler_core` + live `rust_decimal`) & `0x46aa250` (`w1`) | 36 | `src/l1-shared/tests/behavior_emulation_115.rs` (`scale_decimal_to_u64`, `scale_usdc_w1`) |
| `0x421dc00` (`event_context_id` + live `0x38d3100` `rmp_keccak256` / ABI / Keccak-256) | 20 | `src/node115-event-context-id/tests/behavior_emulation_115.rs` (`event_context`) |
| `0x2bdf87f` (`simulate_panic` gate in `begin_block` `0x2bdf270`) | 4 | `src/l1-shared/tests/behavior_emulation_115.rs` (`check_simulate_panic_gate`) |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-l1-shared-behavior-emulation/emulate.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_l1_shared_behavior_emulation_115 -v
```
