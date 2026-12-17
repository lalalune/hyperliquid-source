# RE-011 · Node #115 First-Party `evm` `gas_to_hype_wei` (`0x38c2000`, 171 B) — Clean-Room `rustc 1.95.0` Exact Byte Reconstruction

- **Issue**: `#3918` (`evm`, HyperEVM execution / CoreWriter fee conversion)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0` (`--edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj`), `#![forbid(unsafe_code)]`, zero external dependencies, deterministic double-build.
- **Execution boundary**: Static ELF comparison and clean-room Rust compilation only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Reconstructs **1** previously unmatched, strictly non-overlapping first-party `evm` FDE (`0x38c2000..0x38c20ab`, **171 B**, `0` non-relocation diffs), placing its `__udivti3@got` (`0x64dfaf8`) relocation from non-`evm` `assets` witness `node115-fp-claim-value-434f790` (`167/171 B = 97.66%` raw-equal; `drop_in_place::<Error>` `0x38f6320` honestly left masked as 1 open `PLT32` relocation). `identity` gate remains `false`.

## Reconstructed Node #115 Semantics (`0x38c2000..0x38c20ab`)

- Defaults `gas_limit: Option<u64>` to `200_000` (`0x30d40`) when `None`.
- Multiplies `u128::from(gas) * u128::from(gas_price)` (using `.checked_mul(...).ok_or(BigErr::EvmGasOverflow)?`, explaining the observed `drop_in_place::<Error>` call on unit variant `0x162`).
- Scales 18-decimal EVM wei to 8-decimal HyperCore HYPE wei with ceiling rounding: `prod.div_ceil(10_000_000_000)` (`0x2540be400`).
- Rejects results exceeding `0x0ccc_cccc_cccc_cccb` (`922_337_203_685_477_579`) with `Err(0x162)`, returning `Ok(wei as u64)` (`0x1a2`) otherwise.

## Reproduce & Verify

```bash
(cd research/work-items/RE-011-i3918-evm-gas-to-hype-wei-115 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-011-i3918-evm-gas-to-hype-wei-115/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-011-i3918-evm-gas-to-hype-wei-115/verify.py --double-build
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_evm_i3918_gas_to_hype_wei_115.py
```
