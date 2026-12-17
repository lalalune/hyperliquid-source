# RE-010 #3914: Byte Identity of Three Node #115 `l1-shared` Wrapper/Initializer FDEs (`+1,580 B`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `l1-shared` (Issue #3914, gate `identity`)
- **Static boundary:** Neither ELF is executed.

## Result

`probe/` (two zero-external-dependency local crates `l1_shared_wrappers_probe` + `l1_shared_wrappers_dep`, `0` `crates.io` registry entries in `Cargo.lock`), built twice offline by `cargo +1.95.0 build --offline --locked --release` (`opt-level = 2`, `lto = false`, `codegen-units = 16`, `overflow-checks = true`), reproduces three complete `#115` `.eh_frame` FDEs (`1,580 B` total, **`1,476 / 1,476` non-relocation bytes equal**, `0` extent mismatches, byte-identical across 2 builds):

| Window ID | `#115` FDE | Bytes | Equal Non-Reloc Bytes | Role |
| --- | --- | ---: | ---: | --- |
| `node115-i3914-l1-shared-gated-address-set-46e8b90` | `0x46e8b90..0x46e90c7` | 1,335 | 1,271 / 1,271 | `l1/src/chain_ext.rs` 5-key `BTreeSet<[u8; 20]>` gated static initializer |
| `node115-i3914-l1-shared-chain-ext-tag3-wrapper-46f40b0` | `0x46f40b0..0x46f411d` | 109 | 73 / 73 | `l1/src/chain_ext.rs` tag-3 wrapper selector |
| `node115-i3914-l1-shared-decimal-scaler-w1-46aa250` | `0x46aa250..0x46aa2d8` | 136 | 132 / 132 | `l1-shared` `decimal_scaler` `w1` USDC 6-digit wrapper |

## Observations & Relocation Verification

`verify.py` verifies every single `#115` `.eh_frame` FDE extent and all 26 four-byte relocation displacements:
- `0x46e8b90` (`16` relocs): 5× `BTreeMap::insert_entry` (`0x370bed0`), 4× `.rodata` 20-byte keys (`0x7db80a`, `0x7db81e`, `0x7db832`, `0x7db846`), 4× GOT `memcmp` (`0x64dfb50`), `<BTreeMap as Drop>::drop` (`0x392ea10`), `_Unwind_Resume@PLT` (`0x63f0a50`), GOT `panic_in_cleanup` (`0x64df4c0`).
- `0x46f40b0` (`9` relocs): `LazyLock` state (`0x64fdba8`) and value (`0x64fdb90`), GOT tail-call to `chain_ext_config` (`0x64e5be8` → `0x46f3fc0`), `Once::call_once_force` vtable (`0x6493680`), `Location` (`0x64936a8`), and GOT `Once::call_once_force` (`0x64df9f0`).
- `0x46aa250` (`1` reloc): GOT call to `decimal_scaler_core` (`0x64e6468` → `0x421e9d0`).

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-l1-shared-wrappers-identity/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_l1_shared_wrappers_identity_115 -v
```
