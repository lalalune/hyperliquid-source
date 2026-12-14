# RE-001 · Node #115 `bridge` State Serializer Copy 2 and `BridgeRequest` ABI Encoders (Batch 1)

- **Issue**: `#3917` (`bridge`, `l1/src/bridge2.rs` & `l1/src/bridge_request.rs`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.140"`, `rmp-serde = "=1.3.0"`, `ethers-core = "=2.0.14"`, `ethabi = "=18.0.0"`
- **Execution boundary**: Static binary inspection + independently authored `#![forbid(unsafe_code)]` Rust offline compilation (`--offline --locked`). No captured binary executed. Zero byte transplantation.
- **Gate status**: Advances `bridge` compiled-byte identity coverage; `identity` gate remains `false` (remaining `Bridge2` serializers, core mutation/deposit FDEs, `BridgeRequest` tags 4/6/dispatcher/`to_agent`, and relocation placements remain open for subsequent batches).

## Summary

This batch closes **5 previously unmatched complete `.eh_frame` `.text` FDEs (`2,468 B` total, 100.00% relocation-qualified via `tools/byte_progress.py::compare`, 0 relaxations, 0 overlaps with existing `research/byte-windows.json`)**:

| Window ID | Attribution | Target ELF Range | Size | Raw-equal | Reloc-qual | Relocs | Anchor / Callers |
| --- | --- | --- | ---: | ---: | --- | ---: | --- |
| `node115-i3917-bridge-state-ser-44d27a0` | First-party (`bridge`) | `0x44d27a0..0x44d2ace` | 814 B | 701/814 | 100.00% | 33 | 8 `.rodata` `Bridge2` fields (`0x7d09dd`, `0x7d09f4`, `0x7d0a0a`, `0x459f80`, `0x7d0a10`, `0x7d0a92`, `0x458380`, `0x7d0a95`) |
| `node115-i3917-bridge-abi-tags123-44e6980` | `vendored-crates` (`ethers-core 2.0.14`) | `0x44e6980..0x44e6ae5` | 357 B | 313/357 | 100.00% | 11 | Direct callers in `0x4526230`: `0x452642d`, `0x4526571`, `0x452671e` (`tags 1..=3`) |
| `node115-i3917-bridge-abi-tag7-44e6c40` | `vendored-crates` (`ethers-core 2.0.14`) | `0x44e6c40..0x44e6de4` | 420 B | 360/420 | 100.00% | 15 | Direct caller in `0x4526230`: `0x4526c36` (`tag 7 invalidateWithdrawals`) |
| `node115-i3917-bridge-abi-tag0-44e82d0` | `vendored-crates` (`ethers-core 2.0.14`) | `0x44e82d0..0x44e84a8` | 472 B | 413/472 | 100.00% | 15 | Direct caller in `0x4526230`: `0x45262db` (`tag 0 modifyLocker/modifyFinalizer`) |
| `node115-i3917-bridge-abi-tag5-44e96a0` | `vendored-crates` (`ethers-core 2.0.14`) | `0x44e96a0..0x44e9835` | 405 B | 361/405 | 100.00% | 11 | Direct caller in `0x4526230`: `0x452688b` (`tag 5 requestWithdrawal`) |
| **Total** | **1 first-party (814 B) + 4 vendored (1,654 B)** | **5 complete FDEs** | **2,468 B** | **2,148/2,468** | **5/5** | **85** | **0 relaxations, 0 overlaps** |

## Observations vs Inferences

- **Observations**:
  - All 5 virtual address ranges match exact `.eh_frame` FDE boundaries in `artifacts/node/115/hl-node`.
  - `0x44d27a0` is the second monomorphized `serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` implementation for the 15-field `Bridge2` state struct (companion to `0x291ea40` matched in Wave 5, differing by `dvpd` at `+0x1c0` using an outlined `serialize_field` call instead of an inlined key/colon write). All 8 directly referenced `.rodata` field names are authenticated against `.rodata` bytes.
  - `0x44e6980`, `0x44e6c40`, `0x44e82d0`, and `0x44e96a0` are exact `ethers_core::abi::AbiEncode::encode` monomorphizations for `(String, u64, u64)`, `(String, Vec<H256>, u64)`, `(String, (Address,), bool, u64)`, and `(String, Address, Address, u64, u64)`, directly called via `E8` `call rel32` from the 8-variant `BridgeRequest` dispatcher `0x4526230`.
  - Tag 4 (`0x44e8f00`, 1,940 B) and tag 6 (`0x44ea040`, 1,972 B) use `U256` for `epoch` and `Vec<U256>` for `powers` (established from `0x44e8f55` / `0x44ea095` 32-byte `movups` loads and `0x44ea4ed` `shl $5` stride), with `tag 6` nonce loaded as `u64` at `+0x80`. Both remain for Batch 2 alongside `0x4302cd0`, `0x3da7c40`, `0x4526230`, `0x4526e40`, `0x5afb5a0`, and the three `rmp_serde` `Bridge2` serializers.
- **Inferences**:
  - Rust type/field role labels (`Bridge2`, `BridgeRequest`, `modifyRole`, `requestWithdrawal`, `invalidateWithdrawals`).
- **Remaining gaps**:
  - All 85 relocation fields in these 5 windows remain masked (relocation-qualified, 0 raw-equal windows).
  - Unmatched `bridge` FDEs (`0x5afb5a0`, `0x291e600`, `0x44d2370`, `0x5afb950`, `0x44e8f00`, `0x44ea040`, `0x4526230`, `0x4526e40`, `0x44d7b10`, `0x44d7f10`, `0x44d83f0`, `0x5afedf0`, `0x5aff7c0`, `0x154d390`, `Bridge2` deserializers) and relocation placement across all `bridge` windows remain open.

## Negative Controls (`verify.py --self-test`)

1. `NC1_non_reloc_byte_flip_rejected`: flipping byte 0 of `0x44d27a0` fails `relocation_qualified`.
2. `NC2_truncated_extent_rejected`: truncating the source body raises `ValueError`.
3. `NC3_oob_relocation_rejected`: adding an out-of-bounds relocation raises `ValueError`.
4. `NC4_overlapping_relocation_rejected`: duplicating an existing relocation raises `ValueError`.
5. `NC5_corrupted_target_digest_rejected`: mutating target bytes fails SHA-256 authentication.
6. `NC6_corrupted_rodata_anchor_rejected`: mutating a `.rodata` field-name anchor fails verification.
7. `NC7_all_abi_encoders_byte_flip_rejected`: flipping byte 0 in each of the 4 ABI encoders fails `relocation_qualified`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-001-i3917-bridge-abi-and-state-serialize && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-abi-and-state-serialize/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_abi_and_state_serialize_115.py
# Full offline rebuild verification (uses +1.95.0 --offline --locked):
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-abi-and-state-serialize/verify.py --self-test --rebuild
```
