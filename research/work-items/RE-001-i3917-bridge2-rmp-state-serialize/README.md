# RE-001 · Node #115 `Bridge2` MessagePack (`rmp_serde`) State Serializers & Field Writers

- **Task / Issue**: `RE-001` / GitHub #3917 (`bridge` acceptance)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `edition = "2021"`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `--offline --locked`
- **Pinned crates**: `rmp = "=0.8.14"`, `rmp-serde = "=1.3.0"`, `serde = "=1.0.229"`, `tikv-jemallocator = "=0.6.0"`
- **Safety / Hygiene**: 100% `#![forbid(unsafe_code)]`, independently authored Rust, zero byte transplantation, zero relaxations, zero overlaps.

## Summary

Reconstructs and matches **20 brand-new complete `.eh_frame` `.text` FDEs (`+5,518 B` total, `4,995/5,518` = `90.52%` raw-equal bytes, `4,962/4,962` = `100.00%` non-relocation bytes equal across `139` relocation slots)** covering all three CGU instantiations of `<Bridge2 as serde::Serialize>::serialize` under `rmp_serde::Serializer<&mut Vec<u8>, C>` plus 17 `Bridge2`-specialized `rmp_serde::encode::Compound::serialize_field` FDEs:

| Group | Attribution | Windows | Bytes | Raw-equal B | Reloc slots |
| --- | --- | ---: | ---: | ---: | ---: |
| `<Bridge2 as Serialize>::serialize` (`0x291e600`, `0x44d2370`, `0x5afb950`) | First-party (`bridge`) | 3 | 3,230 | 2,911 | 88 |
| `Compound::serialize_field` (`validator_set_finalized_votes`, `validator_set_signatures`, `withdrawal_signatures`, `withdrawal_finalized_votes`, `12×92 B`) | `vendored-crates` (`bridge`) | 12 | 1,104 | 960 | 36 |
| `Compound::serialize_field` (`last_pruned_deposit_block_number`, `2×145 B`: `0x44f6710`, `0x5b6b0f0`) | `vendored-crates` (`bridge`) | 2 | 290 | 266 | 6 |
| `Compound::serialize_field` (`finished_withdrawal_to_time`, `L1Map` 48 B stride, `3×298 B`: `0x293ece0`, `0x44f7d10`, `0x5b684f0`) | `vendored-crates` (`bridge`) | 3 | 894 | 858 | 9 |
| **Total** | **`bridge`** | **20** | **5,518** | **4,995** | **139** |

### Binary-Backed Structural Findings

1. **`rmp 0.8.14` multi-CGU `write_str` outlining**: Under `rmp = "=0.8.14"` with ThinLTO CGU separation (`bulk` module), `rmp::encode::str::write_str` stays out-of-line (`call`), producing the exact 92 B, 145 B, and 298 B specialized `Compound::serialize_field` helpers and all three `Bridge2` RMP state serializers.
2. **`Bridge2` hybrid sorted-map fields (`base/src/l1_map::L1Map`)**: Both `finished_deposits_data` (`+0x160`, element stride `0x68` = 104 B) and `finished_withdrawal_to_time` (`+0x1a0`, element stride `0x30` = 48 B) use `L1Map<K, V>` (`VecDeque<(K, V)>` / `BTreeMap<K, V>` with `0x8000000000000000` capacity niche) serialized via `Serializer::collect_map(self.iter())` with a tuple-struct iterator wrapper `HybridMapIter(HybridMapIterInner)`.
3. **CGU-specific `Bridge2` serializer variants**:
   - `0x291e600` (`1,088 B`, 30 relocs): `dvpd` (`+0x1c0`) as derived `Duration(f64)` calling `rmp::encode::write_f64`; `last_pruned_deposit_block_number` (`+0x1d0`) calls shared `Compound::serialize_field::<u64>`.
   - `0x44d2370` (`1,066 B`, 29 relocs): `dvpd` (`+0x1c0`) calls outlined `serialize_f64` (`0x4199450`); `last_pruned_deposit_block_number` calls specialized `0x44f6710` (`145 B`).
   - `0x5afb950` (`1,076 B`, 29 relocs): `dvpd` (`+0x1c0`) calls `rmp::encode::write_f64` (`0x4e380c0`); `last_pruned_deposit_block_number` calls specialized `0x5b6b0f0` (`145 B`).
4. **Direct PC32 `.rodata` field-name authentication**: Every single one of the 20 FDEs is directly authenticated against its expected `Bridge2` `.rodata` field name(s) via PC32 displacement resolution into `.rodata`.

## Verification

```sh
(cd research/work-items/RE-001-i3917-bridge2-rmp-state-serialize && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge2-rmp-state-serialize/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_bridge2_rmp_state_serialize_115.py
```

### Negative & Corruption Controls

- 20/20 unmasked 1-bit opcode flips across all 20 FDEs rejected.
- Truncated FDE extent rejected.
- Corrupted `.rodata` field-name anchor rejected.
- Empty relocation mask on `0x291e600` rejected.
- Full staged `tools/byte_progress.py::load_coverage` passes with 0 overlaps.
