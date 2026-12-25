//! Pure-Rust `#![forbid(unsafe_code)]` Cancun EIP-4844 `0x0a` `KZG_POINT_EVALUATION`
//! precompile, grounded in node #115 (`revm-precompile` + `blst`).
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - Unscaled entrypoint (`0x64c07a0 -> 0x5c3ae10..0x5c3afaa`) and scaled wrapper
//!   (`0x46a0eb0 -> 0x6493020 -> 0x5c3afb0..0x5c3b14a`, divisor `40` -> `2_000_000` gas):
//!   checks gas `50_000` (`0xc350`) BEFORE length `192` (`0xc0`).
//! - Versioned hash check (`0x5c3ae7d..0x5c3aeb1`, `0x5c3b013..0x5c3b047`):
//!   `versioned_hash[0] == 0x01` and `sha256(commitment)[1..32] == versioned_hash[1..32]`.
//! - Proof verification (`0x5bebb30..0x5bebfb0`, vtable `+0x68`):
//!   uncompresses 48-byte `commitment` and `proof` with on-curve + `G1[r]` subgroup checks,
//!   strictly validates `z < r` and `y < r` (`0x5c1aec0` `blst_scalar_fr_check`), and checks
//!   `e(commitment - [y]_1, -G2) * e(proof, [tau]_2 - [z]_2) == 1` using `#115`'s embedded
//!   Ethereum Mainnet trusted setup `G2_TAU` (96-byte compressed at `.rodata` `0x9423b0`,
//!   lazily initialized at `0x5bee3b0..0x5bee48e`).
//! - Output on success: 64-byte constant at `#115` `.rodata` `0x943deb`
//!   (`FIELD_ELEMENTS_PER_BLOB = 4096` BE u256 `||` `BLS_MODULUS = r` BE u256).

use std::sync::OnceLock;

use crate::interpreter::PrecompileResult;
use crate::precompile_error::PrecompileError;
use crate::sha256::sha256;

use super::curve::{decode_g1_compressed, decode_g2_compressed, g1_msm, g2_msm, G1Affine, G2Affine};
use super::pairing::pairing_check;

/// Fixed unscaled gas cost of `0x0a` `KZG_POINT_EVALUATION` (`#115` `0x5c3ae31`, `0x5c3afcb`).
pub const KZG_POINT_EVALUATION_GAS: u64 = 50_000;
/// Exact input byte length (`versioned_hash[32] || z[32] || y[32] || commitment[48] || proof[48]`).
pub const KZG_POINT_EVALUATION_INPUT_LEN: usize = 192;
/// EIP-4844 `VERSIONED_HASH_VERSION_KZG` (`#115` `0x5c3ae80`, `0x5c3b016`).
pub const KZG_VERSIONED_HASH_VERSION: u8 = 0x01;

/// BLS12-381 scalar field order `r` (32-byte big-endian; `#115` `.rodata` `0x943e0b`).
pub const BLS12_381_FR_MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48,
    0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Exact 64-byte success output from `#115` `.rodata` `0x943deb`:
/// `FIELD_ELEMENTS_PER_BLOB (4096) || BLS_MODULUS (r)`.
pub const KZG_POINT_EVALUATION_OUTPUT: [u8; 64] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48,
    0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Exact 96-byte Zcash-compressed Ethereum Mainnet KZG trusted setup `[tau]_2`
/// (`g2_monomial[1]`) embedded in `#115` `.rodata` at `0x9423b0` (`0x5bee3b0..0x5bee48e`).
pub const KZG_TRUSTED_SETUP_G2_TAU_COMPRESSED: [u8; 96] = [
    0xb5, 0xbf, 0xd7, 0xdd, 0x8c, 0xde, 0xb1, 0x28, 0x84, 0x3b, 0xc2, 0x87,
    0x23, 0x0a, 0xf3, 0x89, 0x26, 0x18, 0x70, 0x75, 0xcb, 0xfb, 0xef, 0xa8,
    0x10, 0x09, 0xa2, 0xce, 0x61, 0x5a, 0xc5, 0x3d, 0x29, 0x14, 0xe5, 0x87,
    0x0c, 0xb4, 0x52, 0xd2, 0xaf, 0xaa, 0xab, 0x24, 0xf3, 0x49, 0x9f, 0x72,
    0x18, 0x5c, 0xbf, 0xee, 0x53, 0x49, 0x27, 0x14, 0x73, 0x44, 0x29, 0xb7,
    0xb3, 0x86, 0x08, 0xe2, 0x39, 0x26, 0xc9, 0x11, 0xcc, 0xec, 0xea, 0xc9,
    0xa3, 0x68, 0x51, 0x47, 0x7b, 0xa4, 0xc6, 0x0b, 0x08, 0x70, 0x41, 0xde,
    0x62, 0x10, 0x00, 0xed, 0xc9, 0x8e, 0xda, 0xda, 0x20, 0xc1, 0xde, 0xf2,
];

fn trusted_setup_g2_tau() -> G2Affine {
    static G2_TAU: OnceLock<G2Affine> = OnceLock::new();
    *G2_TAU.get_or_init(|| {
        decode_g2_compressed(&KZG_TRUSTED_SETUP_G2_TAU_COMPRESSED, true)
            .expect("node #115 0x9423b0 G2_TAU is a valid G2[r] point")
    })
}

/// Strictly check whether a 32-byte big-endian scalar is `< BLS12_381_FR_MODULUS`.
#[inline]
fn scalar_lt_fr(bytes: &[u8; 32]) -> bool {
    bytes < &BLS12_381_FR_MODULUS
}

/// Execute Cancun EIP-4844 `0x0a` `KZG_POINT_EVALUATION` (`#115` `0x5c3ae10`, `0x5c3afb0`, `0x5bebb30`).
///
/// Gas (`50_000`) is checked **before** input length (`192`).
pub fn run_kzg_point_evaluation(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < KZG_POINT_EVALUATION_GAS {
        return PrecompileResult::OutOfGas;
    }
    if input.len() != KZG_POINT_EVALUATION_INPUT_LEN {
        return PrecompileResult::Failed(Some(PrecompileError::BlobInvalidInputLength));
    }

    let versioned_hash = &input[0..32];
    let mut z = [0u8; 32];
    let mut y = [0u8; 32];
    let mut commitment_bytes = [0u8; 48];
    let mut proof_bytes = [0u8; 48];
    z.copy_from_slice(&input[32..64]);
    y.copy_from_slice(&input[64..96]);
    commitment_bytes.copy_from_slice(&input[96..144]);
    proof_bytes.copy_from_slice(&input[144..192]);

    // `#115` `0x5c3ae7d..0x5c3aeb1`: sha256(commitment) with byte 0 overwritten to 0x01.
    let mut expected_hash = sha256(&commitment_bytes);
    expected_hash[0] = KZG_VERSIONED_HASH_VERSION;
    if expected_hash != versioned_hash {
        return PrecompileResult::Failed(Some(PrecompileError::BlobMismatchedVersion));
    }

    // `#115` `0x5bebb86..0x5bebc6b`: uncompress commitment & proof with on-curve + G1[r] checks.
    let (Some(commitment), Some(proof)) = (
        decode_g1_compressed(&commitment_bytes, true),
        decode_g1_compressed(&proof_bytes, true),
    ) else {
        return PrecompileResult::Failed(Some(PrecompileError::BlobVerifyKzgProofFailed));
    };

    // `#115` `0x5c1aec0`: strict canonical Fr checks `z < r` and `y < r`.
    if !scalar_lt_fr(&z) || !scalar_lt_fr(&y) {
        return PrecompileResult::Failed(Some(PrecompileError::BlobVerifyKzgProofFailed));
    }

    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    let g2_tau = trusted_setup_g2_tau();

    let y_g1 = g1_msm(&[g1], &[y]);
    let c_minus_y = commitment.to_jacobian().add(&y_g1.neg()).to_affine();

    let z_g2 = g2_msm(&[g2], &[z]);
    let tau_minus_z = g2_tau.to_jacobian().add(&z_g2.neg()).to_affine();

    // Verify e(commitment - [y]_1, G2) == e(proof, [tau]_2 - [z]_2)
    //   <=>  e(commitment - [y]_1, -G2) * e(proof, [tau]_2 - [z]_2) == 1.
    if pairing_check(&[(c_minus_y, g2.neg()), (proof, tau_minus_z)]) {
        PrecompileResult::Ok {
            gas_used: KZG_POINT_EVALUATION_GAS,
            output: KZG_POINT_EVALUATION_OUTPUT.to_vec(),
        }
    } else {
        PrecompileResult::Failed(Some(PrecompileError::BlobVerifyKzgProofFailed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_setup_g2_tau_decompresses_and_is_in_g2_subgroup() {
        let tau = trusted_setup_g2_tau();
        assert!(!tau.infinity);
        assert!(tau.to_jacobian().is_in_subgroup());
        // Verify exact x0/x1 bytes match #115 0x9423b0.
        assert_eq!(tau.x.c0.to_be_bytes_48(), KZG_TRUSTED_SETUP_G2_TAU_COMPRESSED[48..96]);
        let mut x1 = KZG_TRUSTED_SETUP_G2_TAU_COMPRESSED[0..48].to_vec();
        x1[0] &= 0x1f;
        assert_eq!(tau.x.c1.to_be_bytes_48().as_slice(), x1.as_slice());
    }
}
