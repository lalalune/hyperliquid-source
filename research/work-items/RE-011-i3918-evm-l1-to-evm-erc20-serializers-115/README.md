# RE-011-i3918-evm-l1-to-evm-erc20-serializers-115

Clean-room `#![forbid(unsafe_code)]`, zero-external-dependency `rustc 1.95.0` compiled-byte reconstruction of **6 previously unmatched first-party `evm` (`#3918`) FDEs (`+4,500 B`)** for `L1ToEvmErc20 { token, system_address, contract, wei, user, send_to_evm_data }` MessagePack (`rmp_serde`) serialization across all 3 Node `#115` CGUs (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched First-Party Windows (Zero Overlap with `research/byte-windows`)

| Window ID | Target VA Range | Size | Relocations Placed (Zero-Peeking) | Surviving Relocs | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-i3918-evm-l1-to-evm-erc20-write-22ea5f0` | `0x22ea5f0..0x22ea82e` | 574 B | 14 / 18 | 4 (`H160` ×3, `SendToEvmData`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-erc20-write-38c1040` | `0x38c1040..0x38c127e` | 574 B | 13 / 18 | 5 (`write_uint`, `H160` ×3, `SendToEvmData`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-erc20-write-5af7240` | `0x5af7240..0x5af747e` | 574 B | 14 / 18 | 4 (`H160` ×3, `SendToEvmData`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-erc20-vec-22ea250` | `0x22ea250..0x22ea5ee` | 926 B | 13 / 17 | 4 (`H160` ×3, `SendToEvmData`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-erc20-vec-38c1280` | `0x38c1280..0x38c161e` | 926 B | 13 / 17 | 4 (`H160` ×3, `SendToEvmData`) | **0** |
| `node115-fp-i3918-evm-l1-to-evm-erc20-vec-5af6ea0` | `0x5af6ea0..0x5af723e` | 926 B | 13 / 17 | 4 (`H160` ×3, `SendToEvmData`) | **0** |

## Zero-Peeking Relocation Basis

- All 26 non-`evm` registered callees (`write_map_len`, `write_array_len`, `write_str`, `write_uint`, `write_uint_vec`, `write_str_vec_oom`, `U256::serialize`, `RawVecInner::do_reserve_and_handle`) are resolved directly from `byte_progress.load_registry(ROOT)`.
- All `.rodata` key labels are resolved via blind exact-hit scans (`b"tokensystem_addresswei"` exact 3-hit block for CGUs 0/1/2, `b"contractUsdcNtli"` 1-hit singleton, `b"userstarPathSome"` 1-hit singleton).
- Unregistered callees (`H160::serialize`, `SendToEvmData::serialize`, CGU-1 `write_uint`) are kept honestly masked (`80/105` relocs placed, `25` surviving, `0` non-relocation diffs).
- Every placed relocation passes `+8 B` shift rejection, `1`-bit flip rejection, exact unlinked-byte reversibility, and deterministic `--double-build` verification under `rustc 1.95.0`.
