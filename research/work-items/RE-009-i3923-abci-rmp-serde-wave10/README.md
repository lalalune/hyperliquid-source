# RE-009-i3923-abci-rmp-serde-wave10

Clean-room Rust 1.95.0 reconstruction of **8** previously uncompared first-party Linux x86-64 Node #115 `abci` (`#3923`) `rmp_serde` serializer FDEs (**`+5,963 B`**, **`0` non-relocation diffs**) across **5** clean-room templates.

## Target

- Artifact: `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `abci` (issue `#3923`)
- Toolchain: `rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`
- Dependencies (offline `--locked`, `#![forbid(unsafe_code)]`): `base_l1map` (local path crate), `rmp-serde = "=1.3.0"`, `rmp = "=0.8.15"`, `serde = "=1.0.228"`, `tikv-jemallocator = "=0.6.0"`.

## Reconstructed Windows (8 FDEs, 5 Templates, +5,963 B)

| VA | Size | Template | Non-Reloc Diffs |
| --- | ---: | --- | ---: |
| `0x2cea160` | 1,454 B | `Compound::serialize_field::<CStaking>` (`c_staking`, 26 fields, copy 1) | 0 |
| `0x56751e0` | 1,454 B | `Compound::serialize_field::<CStaking>` (`c_staking`, 26 fields, copy 2) | 0 |
| `0x282e8a0` | 716 B | `Compound::serialize_field::<H716>` (`h: q/Option<H256>`, copy 1) | 0 |
| `0x5b6a7a0` | 716 B | `Compound::serialize_field::<H716>` (`h: q/Option<H256>`, copy 2) | 0 |
| `0x2ce7870` | 713 B | `Compound::serialize_field::<Delegations>` (`user_to_delegations/validator_to_state`) | 0 |
| `0x2ce88f0` | 352 B | `Compound::serialize_field::<Option<Address>>` (`pmi`) | 0 |
| `0x27564f0` | 279 B | `<S279 as Serialize>::serialize` (`n` skip_if_zero / `m`, copy 1) | 0 |
| `0x5184630` | 279 B | `<S279 as Serialize>::serialize` (`n` skip_if_zero / `m`, copy 2) | 0 |

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-rmp-serde-wave10/verify.py --self-test --rebuild
python3 -B -O -m unittest -v tests/test_abci_i3923_rmp_serde_wave10_115.py
```
