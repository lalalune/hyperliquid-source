# RE-009-i3923-abci-field-serializers-wave1 — Node #115 ABCI Struct-Field Serializers (Wave 1, +103 FDEs / +9,552 B)

- **Issue**: #3923 (`Node #115 acceptance: ABCI state machine and consensus execution (abci)`)
- **Component**: `abci` (strictly disjoint first-party `.eh_frame` `.text` FDEs)
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie`, zero external crates, `#![forbid(unsafe_code)]`, zero byte transplantation)
- **Gates**: `abci.identity` remains `false` (Wave 1 cuts `abci` uncompared first-party disjoint FDEs by 103 FDEs / `+9,552 B`; full component closure remains in progress).

## Summary of Matched Uncompared First-Party `.text` FDEs

| Shape | ABI / Behavior | FDEs | Bytes | Relocs/FDE | Non-Reloc Diffs | Relocation-Qualified |
|---|---|---:|---:|---:|---:|---|
| `field_92_val_first` | Constant-key `rmp_serde` named/compact field serializer (`ser_val_first`) across 35 recovered `#115` field names | 64 | 5,888 | 3 | 0 | 64/64 (`true`) |
| `field_96_ser_first` | Constant-key `rmp_serde` named/compact field serializer (`ser_ser_first`) across 16 recovered `#115` field names | 31 | 2,976 | 4 | 0 | 31/31 (`true`) |
| `field_86_val_first` | Dynamic `&str`-key `rmp_serde` named/compact field serializer (`ser_val_first`) | 4 | 344 | 2 | 0 | 4/4 (`true`) |
| `field_86_ser_first` | Dynamic `&str`-key `rmp_serde` named/compact field serializer (`ser_ser_first`) | 4 | 344 | 2 | 0 | 4/4 (`true`) |
| **Total** | **103 previously uncompared `abci` FDEs (53 compiled templates)** | **103** | **9,552** | **332 total** | **0** | **103/103 (`true`)** |

- **Raw-equal bytes**: `8,304 / 9,552 B` (86.93%), `1,328` masked relocation bytes (`332` sites), `0` non-relocation diffs.
- **Established semantics**: Each FDE inspects `SerState.named` at `[rsi+0xb]`; when named mode is active, invokes `rmp::encode::str::write_str` (`0x25e8750` / `0x57cf860`) with the exact recovered field key (e.g. `default_hip3_limits`, `action_delayer`, `bridge2`, `allowed_validators`, `l1_to_evm_native_token_queue`, `l1_to_evm_erc20_queue`, `disabled_core_writer_actions`, `disabled_precompiles`, `tem`, `uobc`, `bog`, `otq`, `utd`, `qts`, `ots`), maps `WriteErr` (niche `Ok = 2`) into 5-variant `RmpSerdeErr::InvalidValueWrite` (`0x8000_0000_0000_0000`), and tail-calls the field value serializer.

## Verification & Negative Controls

```bash
python3 -O research/work-items/RE-009-i3923-abci-field-serializers-wave1/verify.py --self-test --rebuild
python3 -O -m unittest -v tests/test_abci_i3923_field_serializers_wave1_115.py
(cd research/work-items/RE-009-i3923-abci-field-serializers-wave1 && sha256sum -c MANIFEST.sha256)
```

All 6 negative/corruption controls are verified to reject (`non_reloc_1byte_flip`, `target_va_shift_plus1`, `target_va_shift_minus1`, `dropped_reloc_92b`, `dropped_reloc_86b`, `out_of_bounds_relocation`).

## Remaining Gaps

- All 103 windows are `relocation_qualified=true` (`0` non-relocation diffs) with 332 relocation sites pending target-symbol placement closure.
- Remaining unmatched first-party `abci` FDEs continue in subsequent waves.
