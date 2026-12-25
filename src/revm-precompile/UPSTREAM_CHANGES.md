# Provenance and Change List — `z_forks/revm-precompile`

- **Target binary:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Upstream basis:** `revm-precompile` `36.0.0` / `36.0.1` (`revm 40.0.3` era; linked registry also verified against `41.0.0` wave-5 build in `RE-002-node115-revm-precompiles-link`).
- **Upstream license:** `MIT` (permissive).
- **This crate's authorship & license:** Independently authored clean-room Rust reconstruction under `MIT`, with zero external crates.io dependencies (`#![forbid(unsafe_code)]`).
- **Verified `#115` FDE coverage (`23/23` Location-FDEs matched, `24,911/24,911 B`: 18 raw-equal, 5 relocation-qualified):**
  - `34/34` (`100%`) exact `file:line:col` matches across all 12 panic-bearing files (`src/bls12_381/{blst,g1_msm,g2_msm,pairing}.rs`, `src/bls12_381_utils.rs`, `src/bn254.rs`, `src/bn254/arkworks.rs`, `src/kzg_point_evaluation/blst.rs`, `src/lib.rs`, `src/modexp.rs`, `src/secp256k1.rs`, `src/secp256k1/bitcoin_secp256k1.rs`).
  - Registry initialization and extend routines (`0x5c17bd0`, `0x5c184e0`, `0x5c18c60`, `9,403 B` unmasked linked match) documented in `research/work-items/RE-002-node115-revm-precompiles-link`.
  - HyperEVM scaled standard-precompile selector (`0x46a0eb0..0x46a0fa1`, `241 B`, `.data.rel.ro` `0x6492f30`) documented in `research/work-items/RE-011-node115-evm-scaled-precompile-selector-identity`.
- **Change list vs upstream `revm-precompile`:**
  1. Zero line shifts observed across all 12 panic-bearing precompile files in `#115`.
  2. Paired in HyperEVM with scaled gas divisors for 7 standard precompiles (`0x01` `/5`, `0x05..=0x09` `/10`, `0x0a` `/40`) alongside custom read precompiles (`0x0800..`).
  3. Provides the spec-keyed precompile registry (`0x01..=0x11`, `0x100` P256VERIFY), EIP-2537 BLS12-381 G1/G2 MSM discount tables, identity precompile, and scaled-divisor table without external crates.io lockfile sources.
