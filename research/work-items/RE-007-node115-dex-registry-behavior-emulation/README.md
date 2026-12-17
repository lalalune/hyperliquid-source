# RE-007 Node #115 `dex-registry` Behavior Emulation Closure (`behavior` evidence)

- **Target binary:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `dex-registry` (Issue #3920)
- **Implementation crates:** `src/dex-registry`, `src/node115-hip3-disabled-state-codec`, `src/node115-hip3-disabled-record`
- **Claim status:** observation for all emulated `#115` machine-code outputs, `.data.rel.ro` variant tables, and
  binary byte-patch controls; inference for Rust type/function names. `artifacts/node/115/hl-node` is never executed;
  its bytes are read as data by `tools/x86_115.py` after verifying SHA-256. Does not flip `research/progress.json`.

## Scope Covered (Closes `#356` `dex-registry` `behavior` Checklist)

### 1. Live `tools/x86_115.py` emulation in this packet (`emulate.py` — 672 vectors across 18 `#115` FDEs + 12/12 controls)

| Domain | `#115` FDEs emulated | Vectors | Replayed against Rust |
| --- | --- | ---: | --- |
| HIP-3 schema/record decode & encode | `0x2b94d80` (`DexKind` RMP `visit_str`), `0x2b94ca0` (`DexKind` `visit_bytes`), `0x2b955c0` (`DisabledState` RMP `visit_str`), `0x2b954f0` (`DisabledState` JSON `visit_str`), `0x2ba41c0` (`Hip3Star` RMP `visit_str`), `0x2ba4030` (`Hip3Star` JSON `visit_str`), `0x2bc06a0` (`Hip3DisabledRecord` / `Hip3State` 5-field MessagePack encoder) | 130 | `DexKind::from_name`/`visitor_result_word`, `DisabledState::from_name`/`tagged_result_word`, `Hip3DeployAction::from_hip3_star_name`, `node115_hip3_disabled_record::encode`, `Hip3State::encode_msgpack` |
| `PerpDexes`/`Clearinghouses` indexing | `0x4201750` (`PerpDexes::get`, `0x200`), `0x42017d0` (`get_mut`), `0x446b2f0`/`0x446b370` (`Clearinghouses::get`, `0x510`), `0x446b3f0` (`get_mut`) | 375 | `DexRegistry::get`/`get_mut`, `OBSERVED_PERP_DEX_STRIDE`, `OBSERVED_CLEARINGHOUSE_STRIDE` |
| Name & symbol lookups | `0x446af70` (`get_by_name`), `0x446b070` (`get_mut_by_name`), `0x446aef0` (`pdi_by_symbol` colon splitter + real sysroot `CharSearcher` `0x43cd290`) | 29 | `DexRegistry::pdi_by_name`, `dex_name_from_symbol` |
| Zipped cross-DEX account scans | `0x2c774c0` & `0x560f890` (both compiled copies, equal & unequal lengths, length diagnostic `0x64e4ea8`, house/perp/global/final short-circuit, `Once` slow path) | 124 | `dex_registry::scan::any_account_entry` |
| Clearinghouse slot apply | `0x38b4700..0x38b4a38` (`Existing` clearinghouse-before-perp OOB panics, `word_58` pass-through, prepare/apply Err & Ok; `New` box+0x200 routing, 3-step error cleanup `0x38f9d40`+`0x38fb820`+`sdallocx(0x710)`, Ok preservation) | 14 | `dex_registry::registry::apply_clearinghouse_slot` |

### 2. Companion live `tools/x86_115.py` deploy/sub-deployer admission packets (re-verified together in `tests/test_dex_registry_behavior_emulation_115.py`)

- `RE-010-node115-set-sub-deployers-adapter` (`0x29467e0` deploy adapter account gate + twin wrappers `0x52563e0`/`0x52562e0` -> `src/dex-registry/tests/deploy_account_gate_emulated.rs`).
- `RE-010-node115-dex-disable-precedence/authorization-emulation` (`0x2c47660` deploy dispatcher authorization & disable precedence -> `src/dex-registry/tests/authorization_emulated.rs`).
- `RE-010-node115-set-sub-deployers-action` (`0x2c47660` raw 11 `setSubDeployers` end-to-end -> `src/dex-registry/tests/set_sub_deployers_action_emulated.rs`).
- Plus existing live-emulated `src/dex-registry/tests/` suites (`oi_caps_resolve_emulated.rs`, `oi_caps_apply_emulated.rs`, `oi_state_emulated.rs`, `sub_deployer_table_decode_emulated.rs`, `sub_deployer_table_insert_emulated.rs`).

## Negative Corruption Controls (12/12 Rejected)

`emulate.py --self-test` applies 12 single-byte mutations across all emulated `#115` FDEs (`0x2b94d80`, `0x2b955c0`,
`0x2b954f0`, `0x2ba41c0`, `0x2bc06a0`, `0x4201750`, `0x446b2f0`, `0x446af70`, `0x446aef0`, `0x2c774c0`, `0x560f890`,
`0x38b4700`) and confirms every mutation changes emulated output or triggers a trap/assertion ([offline.log](offline.log)).

## Verification

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-behavior-emulation/emulate.py --self-test
(cd research/work-items/RE-007-node115-dex-registry-behavior-emulation && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_dex_registry_behavior_emulation_115
```
