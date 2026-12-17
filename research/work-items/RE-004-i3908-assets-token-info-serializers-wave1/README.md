# RE-004 #3908 · `assets` `SpotMeta::TokenInfo` and `GasAuction` Field Serializers (Wave 1)

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `assets` (`#3908`)
- **Source:** [token_info_serializers.rs](token_info_serializers.rs) (`#![forbid(unsafe_code)]`, zero external dependencies)
- **Compiler:** `rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C relocation-model=pie -C codegen-units=16` (verified bit-for-bit deterministic across two independent builds)

## Summary

Clean-room reconstruction of **19 previously uncompared first-party `assets` FDEs (`5,053 B`)** across **7 field-serializer families** called by `SpotMeta::TokenInfo::serialize` (`0x2926b60` and its sibling CGUs) and `GasAuction::serialize` (`0x2bad560`):

| Family | CGU FDEs | Size each | Total B | Relocs | Non-reloc diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `TokenInfo::non_circulating_users` | `0x293e3f0`, `0x3d36840`, `0x5ab0db0` | 207 B | 621 B | 15 | 0 |
| `TokenInfo::deployer_trading_fee_share` | `0x293c3c0`, `0x3d33ac0`, `0x5aaf370` | 252 B | 756 B | 15 | 0 |
| `TokenInfo::deploy_gas_token` | `0x293d860`, `0x3d32a20`, `0x5aadb30` | 240 B | 720 B | 12 | 0 |
| `TokenInfo::annotation` | `0x293f140`, `0x3d31450`, `0x5aafb70` | 297 B | 891 B | 12 | 0 |
| `TokenInfo::evm_contract` | `0x293fb80`, `0x3d31cd0`, `0x5aae6d0` | 295 B | 885 B | 12 | 0 |
| `TokenInfo::frozen_users` | `0x293e2b0`, `0x3d2f880`, `0x5ab05b0` | 312 B | 936 B | 12 | 0 |
| `GasAuction::min_gas` | `0x2ce70c0` | 244 B | 244 B | 3 | 0 |
| **Total** | **19 FDEs** | — | **5,053 B** | **81** | **0** |

## Evidence & Controls

- **Observations:** All 19 target windows match exact `.eh_frame` FDE bounds and have 0 overlaps with existing registered windows. Across `5,053 B`, all `4,729 / 4,729` non-relocation bytes match Node `#115` with `0` diffs; every one of the `81` masked 4-byte `R_X86_64_{PC32,PLT32}` relocations is decoded and verified against its `#115` role (`RawVecInner::do_reserve_and_handle` CGU-band targets `{0x231e050, 0x2ef3770, 0x43bd910, 0x5963a10}`, exact 16-byte `.rodata` XMM key constants, and `.text` value-serializer callees).
- **Behavioral & negative controls:** Built-in `rustc --test` suite exercises `named in {0, 1, 2}`, exact msgpack fixstr markers (`0xb5`, `0xba`, `0xb0`, `0xaa`, `0xac`, `0xa7`), and `Option` `None -> 0xc0` vs `Some` delegation. `verify.py` verifies `76/76` negative controls (`end + 1` length shift, entry opcode flip, interior non-relocation byte flip, and relocation displacement corruption — 4 per FDE, all rejected).
- **Inferences & unknowns:** Original Rust symbol names, derive macro expansion provenance, value-serializer callees behind the call boundary, linker placement, and whole-ELF equivalence remain outside this packet. This packet does not claim a full-scope `identity` gate for `assets`.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-004-i3908-assets-token-info-serializers-wave1/verify.py --check --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_assets_i3908_token_info_serializers_wave1_115.py
```
