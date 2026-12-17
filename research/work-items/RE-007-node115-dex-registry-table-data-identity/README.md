# RE-007-node115-dex-registry-table-data-identity

- **Target:** Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032 B`, read as data, never executed)
- **Issue / Component:** `#3920` (`dex-registry`, `4/4` data-identity pillar; no code byte windows registered)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, offline `--locked` under empty `CARGO_HOME`, `0` `crates.io` registry entries in `harness/Cargo.lock`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, vendored `serde 1.0.229` + `serde_json 1.0.152` + `tikv-jemallocator 0.6.0`
- **Coverage:** **3532 B** of node `#115` `.rodata` + `.data.rel.ro` tables verified (`2` `.rodata` constant tables = `44/44 B` raw-equal; `13` `.data.rel.ro` `serde_derive` `VARIANTS`/`FIELDS` types across `36` `#115` CGU copies = `3392 B` with `100%` `R_X86_64_RELATIVE` + length + pointed-to text equality; `4` `l1/src/dex_registry/*` panic `Location` records = `96 B`; `6/6` negative controls rejected; `2x` deterministic offline rebuild).

## `.rodata` Constant Tables

| Table | `#115` VA | Bytes | Result | Role |
|---|---|---:|---|---|
| `MAX_PERPS` | `0x4575a0` | `32` | `32/32` raw-equal | [usize; 4] = [15, 100, 100, 150] HIP-3 perp cap per chain (read by 0x447d760) |
| `DEFAULT_TIME` | `0x7bd538` | `12` | `12/12` raw-equal | Time12([0x1a, 0x40, 0xf6, 0, ...]) default oracle timestamp (read by 0x446bf60) |

## `.data.rel.ro` `serde_derive` `VARIANTS` / `FIELDS` Tables

Every harness table is located via Capstone RIP-relative `lea` operands inside its compiled `serde_derive` visitor/deserializer symbol (never by searching for node bytes). Every pointer word is zero in both images with an `R_X86_64_RELATIVE` relocation, every length word is raw-equal, and every pointed-to UTF-8 string is byte-equal across all `#115` CGU copies.

| Type | Entries | B/copy | `#115` CGU copies | Sample entries |
|---|---:|---:|---|---|
| `DexKind` | 2 | 32 | 3 (`0x644cbb0`, `0x648a408`, `0x64a9c20`) | `Main`, `Hip3` |
| `DisabledState` | 3 | 48 | 3 (`0x644cbe8`, `0x648a5b8`, `0x64a9c70`) | `Na`, `UserDisabled`, `ValidatorDisabled` |
| `Hip3Star` | 4 | 64 | 3 (`0x644d2a0`, `0x648a708`, `0x64a9e90`) | `modifyApproval`, `modifyBackstopLiquidatorApproval`, `setReduceOnly`, `cancel` |
| `PerpDeployAction` | 18 | 288 | 3 (`0x643ef28`, `0x64687c8`, `0x64a2fd8`) | `registerAsset`, `registerAsset2`, `setOracle`, `haltTrading`, ... |
| `RegisterPerpAsset` | 5 | 80 | 3 (`0x643faa8`, `0x64927c8`, `0x64a7898`) | `coin`, `szDecimals`, `oraclePx`, `marginTableId`, ... |
| `RegisterPerpAsset2` | 5 | 80 | 3 (`0x643fb38`, `0x6492878`, `0x64a7928`) | `coin`, `szDecimals`, `oraclePx`, `marginTableId`, ... |
| `OutcomeFieldType` | 7 | 112 | 3 (`0x6432c68`, `0x648b458`, `0x64aa080`) | `dateTime`, `date`, `string`, `shortString`, ... |
| `OutcomeTemplateAction` | 5 | 80 | 3 (`0x643ae90`, `0x6476260`, `0x649c398`) | `registerAndAssociateNamedOutcomeFromTemplate`, `registerQuestionFromTemplate`, `registerStandaloneOutcomeFromTemplate`, `settleOutcome`, ... |
| `OutcomeDeployAction` | 13 | 208 | 3 (`0x643fe38`, `0x648b0c8`, `0x64a0fc0`) | `registerTokensAndStandaloneOutcome`, `registerTokensAndQuestion`, `settleOutcome`, `settleQuestion2`, ... |
| `OutcomeEntryKind` | 3 | 48 | 3 (`0x643ff78`, `0x648b1b8`, `0x64a10f0`) | `standaloneOutcome`, `question`, `questionOutcome` |
| `OutcomeTokenOp` | 4 | 64 | 1 (`0x643fa38`) | `splitOutcome`, `mergeOutcome`, `mergeQuestion`, `negateOutcome` |
| `DexTransfer` | 3 | 48 | 3 (`0x64402e8`, `0x6492dd8`, `0x64a7d68`) | `dex`, `ntl`, `isDeposit` |
| `VenueActivate` | 2 | 32 | 2 (`0x6437430`, `0x64b7e48`) | `activate`, `deactivate` |

## `.data.rel.ro` `core::panic::Location` Records (`l1/src/dex_registry/*`)

| `#115` VA | Bytes | Source Location | `R_X86_64_RELATIVE` target |
|---|---:|---|---|
| `0x6483e08` | 24 | `l1/src/dex_registry/perp_dex.rs:29:29` | `0x433bb6` |
| `0x6483e20` | 24 | `l1/src/dex_registry/perp_dex.rs:34:33` | `0x433bb6` |
| `0x648b990` | 24 | `l1/src/dex_registry/clearinghouses.rs:11:29` | `0x434c18` |
| `0x648b9a8` | 24 | `l1/src/dex_registry/clearinghouses.rs:17:33` | `0x434c18` |

## Reproduce

```bash
python3 research/work-items/RE-007-node115-dex-registry-table-data-identity/verify.py --live --self-test
python3 -m unittest tests/test_dex_registry_table_data_identity_115.py
```
