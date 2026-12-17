# RE-009-i3923-abci-large-structs-wave11

- **Component:** `abci` (GitHub Issue `#3923`)
- **Target:** Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler:** `rustc 1.95.0` (`--edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=true -C codegen-units=1 --emit=obj`), `#![forbid(unsafe_code)]`, **zero external Cargo dependencies** (`0` `crates.io` registry entries).

## Scope

Deterministic clean-room reconstruction of **8** previously unregistered Node `#115` `abci` `rmp_serde` `Compound::serialize_field<Struct>` FDEs (**6,813 bytes** across **7** distinct struct families, **0 non-relocation byte diffs**, exact `.eh_frame` FDE extent match):

| VA | End | Size | Family | Caller provenance |
| --- | --- | ---: | --- | --- |
| `0x3d2f090` | `0x3d2f4e7` | 1,111 | `Msc12` (`msc`, 12 fields) | `0x3c13960` (called only by `abci` `0x422ed40`) |
| `0x3d31f50` | `0x3d32125` | 469 | `MultiSigTracker` (`multi_sig_tracker`, `L1Map` stride 56) | `0x3c13960` (`abci`) |
| `0x3d33340` | `0x3d33568` | 552 | `Soh` (`soh`, 5 fields) | `0x3c13960` (`abci`), `abci_bracketed_residual` |
| `0x3d33cc0` | `0x3d3419d` | 1,245 | `Outr` (`outr`, 21 fields) | `0x3c13960` (`abci`) |
| `0x3d34590` | `0x3d346a0` | 272 | `ValidatorL1StreamTracker` (`validator_l1_stream_tracker`, 1 field) | `0x3c13960` (`abci`) |
| `0x3d36020` | `0x3d36476` | 1,110 | `ActionDelayer` (`action_delayer`, 6 fields, 3 `L1Map`s) | `0x3c13960` (`abci`), `abci_bracketed_residual` |
| `0x3d36b70` | `0x3d36f73` | 1,027 | `Ctr` (`ctr`, 8 `skip_serializing_if` fields, CGU-1) | `0x3c13960` (`abci`) |
| `0x5679120` | `0x5679523` | 1,027 | `Ctr` (`ctr`, 8 `skip_serializing_if` fields, CGU-2) | `abci` `0x5480950` & `0x5481900` (`AbciState` serializers) |

## Verification

```bash
python3 research/work-items/RE-009-i3923-abci-large-structs-wave11/verify.py --verify --rebuild
python3 -m unittest tests.test_abci_i3923_large_structs_wave11_115
```

- Double-build deterministic object output (`obj1 == obj2`).
- Rust layout & execution unit tests (`rustc +1.95.0 --edition=2021 --test`).
- 6 negative controls (1-bit body flip, +1 relocation shift, dropped relocation, size truncation, shifted target VA, missing `#![forbid(unsafe_code)]`).
