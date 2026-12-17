# RE-001-i3925-vaults-rmp-serializers-wave1

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `vaults` (`#3925`)
- **Source:** `vaults_rmp_serializers_wave1.rs` (`#![forbid(unsafe_code)]`, zero external Cargo dependencies, compiled with `rustc +1.95.0 --crate-type=lib --emit=obj -O -C opt-level=3 -C codegen-units=1 -C target-cpu=x86-64 -C panic=unwind`)

## Reconstructed First-Party `vaults` `rmp_serde` Serializers (`11` FDEs, `5,810 B`, `0` non-relocation byte diffs)

| Family | Compiled Shape | Node #115 VAs | Count | Bytes | Grounding |
|---|---|---|---:|---:|---|
| `Vault::user_states` | `ser_vault_user_states_289` | `0x293e850`, `0x44f6ac0`, `0x4e0de30` | 3 | 867 | Direct call xrefs from `Vault::serialize` (`0x28ba007`, `0x44a68cf`, `0x4d7f00f`); field key `"user_states"` + `L1Map::iter_wrap` |
| `ChildVaults` | `ser_child_vaults_426` | `0x27690d0`, `0x46d80d0`, `0x53cde80` | 3 | 1,278 | Tagged struct variant (`Compound::begin(se, 3)`) with keys `"childVaultAddresses"` and `"assets"` (`"UnvalidatedCollection"`) |
| `VaultUserState` | `ser_vault_user_state_643`, `ser_vault_user_state_707`, `ser_vault_user_state_679` | `0x28baef0`, `0x44a7470`, `0x4d7f3b0` | 3 | 2,029 | 4-field struct: inlined `"o"` (`{"f": f64, "b": u64}`), `"n"` (`i64`), `"v"` (`Time`), `"l"` (`Time`); `.rodata` string table `oownershipnnet_ledger_changevllast_deposit_time` |
| `Vault` | `ser_vault_808`, `ser_vault_828` | `0x28b9e30`, `0x4d7ee30` | 2 | 1,636 | CGU1 & CGU3 twins of `Vault::serialize` (13 fields: `name`, `description`, `create_time`, `vault_user`, `leader`, `user_states`, `leader_commission`, `is_closed`, `max_distributable`, `allow_deposits`, `relationship`, `always_close_on_withdraw`, `b7`); `BoolArg(bool)` reproduces LLVM `ArgPromotion` (`i8` without `zeroext`) aligned 4-byte load at `+0xb4` |

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-001-i3925-vaults-rmp-serializers-wave1/verify.py --double-build`
- `PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_vaults_i3925_rmp_serializers_wave1_115.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 -O -B tools/verify_packets.py`
