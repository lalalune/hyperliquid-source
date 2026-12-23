//! Pure-Rust `#![forbid(unsafe_code)]` Ethereum BN254 (alt_bn128) G1 precompiles
//! `0x06` (`ecAdd`) and `0x07` (`ecMul`), grounded in node #115 (`revm-precompile`
//! EIP-196 / EIP-1108 Istanbul gas schedule).
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - `0x06` (`ecAdd`): thunk `0x46e8790..0x46e879e` passes `0x96` (`150`) gas to
//!   GOT `0x64eaec8 -> 0x5c15e20..0x5c1607d` (pads/truncates to `128` bytes, calls
//!   `DefaultCrypto` vtable `+0x30` `0x64bff90 -> 0x5beb3d0..0x5beb600`).
//!   Scaled table: `0x46a0eb0 -> 0x6492f98 (0x6492f80 + 0x18) -> 0x46e8790`, divisor `10`.
//! - `0x07` (`ecMul`): thunk `0x46e7fe0..0x46e7fee` passes `0x1770` (`6000`) gas to
//!   GOT `0x64eaec0 -> 0x5c16080..0x5c162ad` (pads/truncates to `96` bytes, calls
//!   `DefaultCrypto` vtable `+0x38` `0x64bff98 -> 0x5beb600..0x5bebab1`).
//!   Scaled table: `0x46a0eb0 -> 0x6492fc0 (0x6492fa8 + 0x18) -> 0x46e7fe0`, divisor `10`.
//! - Point decoder `0x5beaf10..0x5beb141`: rejects `x >= p` or `y >= p`, accepts
//!   `(0, 0)` as the point at infinity `O`, otherwise verifies `y^2 == x^3 + 3 (mod p)`.
//!   On `0x07`, point validation runs before scalar reduction (so `0 * invalid_point`
//!   still fails with `PrecompileResult::Failed`).

use crate::field256::{FieldParams, Fp, JacobianPoint};
use crate::interpreter::PrecompileResult;
use crate::precompile_error::PrecompileError;

/// EIP-1108 Istanbul gas cost of BN254 `ecAdd` (`#115` `0x46e8793: mov $0x96, %ecx`).
pub const BN254_ADD_GAS: u64 = 150;

/// EIP-1108 Istanbul gas cost of BN254 `ecMul` (`#115` `0x46e7fe3: mov $0x1770, %ecx`).
pub const BN254_MUL_GAS: u64 = 6_000;

/// BN254 base field prime `p = 21888242871839275222246405745257275088696311157297823662689037894645226208583`.
pub(crate) const BN254_P: FieldParams = FieldParams {
    modulus: [
        0x3c20_8c16_d87c_fd47,
        0x9781_6a91_6871_ca8d,
        0xb850_45b6_8181_585d,
        0x3064_4e72_e131_a029,
    ],
    r: [
        0xd35d_438d_c58f_0d9d,
        0x0a78_eb28_f5c7_0b3d,
        0x666e_a36f_7879_462c,
        0x0e0a_77c1_9a07_df2f,
    ],
    r2: [
        0xf32c_fc5b_538a_fa89,
        0xb5e7_1911_d445_01fb,
        0x47ab_1eff_0a41_7ff6,
        0x06d8_9f71_cab8_351f,
    ],
    inv: 0x87d2_0782_e486_6389,
    m_minus_2: [
        0x3c20_8c16_d87c_fd45,
        0x9781_6a91_6871_ca8d,
        0xb850_45b6_8181_585d,
        0x3064_4e72_e131_a029,
    ],
};

/// BN254 scalar field order `r` (`#115` `0x5beb711..0x5beb778`).
pub const BN254_R_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Decode a 64-byte big-endian BN254 G1 point (`#115` `0x5beaf10`):
/// an error if `x >= p`, `y >= p`, or non-zero `(x, y)` fails `y^2 == x^3 + 3 (mod p)`;
/// `Ok(None)` for the point at infinity `(0, 0)`, or `Ok(Some((x, y)))` otherwise.
pub(crate) fn decode_g1_affine(bytes: &[u8; 64]) -> Result<Option<(Fp, Fp)>, PrecompileError> {
    let x_bytes: &[u8; 32] = bytes[0..32].try_into().expect("32-byte slice");
    let y_bytes: &[u8; 32] = bytes[32..64].try_into().expect("32-byte slice");
    let x = field(x_bytes)?;
    let y = field(y_bytes)?;
    if x.is_zero() && y.is_zero() {
        return Ok(None);
    }
    let three = Fp::from_u64(3, &BN254_P);
    let lhs = y.square(&BN254_P);
    let rhs = x.square(&BN254_P).mul(x, &BN254_P).add(three, &BN254_P);
    if lhs != rhs {
        return Err(PrecompileError::Bn254AffineGFailedToCreate);
    }
    Ok(Some((x, y)))
}

/// A coordinate below `p`.
pub(crate) fn field(bytes: &[u8; 32]) -> Result<Fp, PrecompileError> {
    Fp::from_be_bytes_strict(bytes, &BN254_P).ok_or(PrecompileError::Bn254FieldPointNotAMember)
}

/// Decode a 64-byte big-endian BN254 G1 point into Jacobian coordinates.
fn decode_g1(bytes: &[u8; 64]) -> Result<JacobianPoint, PrecompileError> {
    Ok(match decode_g1_affine(bytes)? {
        None => JacobianPoint::INFINITY,
        Some((x, y)) => JacobianPoint::from_affine(x, y, &BN254_P),
    })
}

/// Encode a BN254 G1 point as 64 big-endian bytes (`[0u8; 64]` for infinity `O`).
fn encode_g1(pt: &JacobianPoint) -> [u8; 64] {
    let mut out = [0u8; 64];
    if let Some((x, y)) = pt.to_affine(&BN254_P) {
        out[0..32].copy_from_slice(&x.to_be_bytes(&BN254_P));
        out[32..64].copy_from_slice(&y.to_be_bytes(&BN254_P));
    }
    out
}

/// Pure BN254 G1 point addition (`p1 + p2`); an error if either point is invalid.
pub fn bn254_g1_add(p1: &[u8; 64], p2: &[u8; 64]) -> Result<[u8; 64], PrecompileError> {
    let a = decode_g1(p1)?;
    let b = decode_g1(p2)?;
    Ok(encode_g1(&a.add(&b, &BN254_P)))
}

/// Pure BN254 G1 scalar multiplication (`scalar * point`); validates `point` before
/// scalar multiplication and returns an error if `point` is invalid.
pub fn bn254_g1_mul(point: &[u8; 64], scalar_be: &[u8; 32]) -> Result<[u8; 64], PrecompileError> {
    let p = decode_g1(point)?;
    Ok(encode_g1(&p.scalar_mul(scalar_be, &BN254_P)))
}

/// Execute precompile `0x06` (`ecAdd`) matching `#115` `0x46e8790 -> 0x5c15e20 -> 0x5beb3d0`.
pub fn run_bn254_add(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < BN254_ADD_GAS {
        return PrecompileResult::OutOfGas;
    }
    let mut padded = [0u8; 128];
    let copy_len = input.len().min(128);
    padded[..copy_len].copy_from_slice(&input[..copy_len]);
    let p1: &[u8; 64] = padded[0..64].try_into().expect("64-byte slice");
    let p2: &[u8; 64] = padded[64..128].try_into().expect("64-byte slice");
    match bn254_g1_add(p1, p2) {
        Ok(out) => PrecompileResult::Ok {
            gas_used: BN254_ADD_GAS,
            output: out.to_vec(),
        },
        Err(error) => PrecompileResult::Failed(Some(error)),
    }
}

/// Execute precompile `0x07` (`ecMul`) matching `#115` `0x46e7fe0 -> 0x5c16080 -> 0x5beb600`.
pub fn run_bn254_mul(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < BN254_MUL_GAS {
        return PrecompileResult::OutOfGas;
    }
    let mut padded = [0u8; 96];
    let copy_len = input.len().min(96);
    padded[..copy_len].copy_from_slice(&input[..copy_len]);
    let pt: &[u8; 64] = padded[0..64].try_into().expect("64-byte slice");
    let scalar: &[u8; 32] = padded[64..96].try_into().expect("32-byte slice");
    match bn254_g1_mul(pt, scalar) {
        Ok(out) => PrecompileResult::Ok {
            gas_used: BN254_MUL_GAS,
            output: out.to_vec(),
        },
        Err(error) => PrecompileResult::Failed(Some(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g1_generator() -> [u8; 64] {
        let mut g = [0u8; 64];
        g[31] = 1;
        g[63] = 2;
        g
    }

    #[test]
    fn bn254_g1_group_order_and_identity_laws() {
        let g = g1_generator();
        let inf = [0u8; 64];
        assert_eq!(bn254_g1_add(&inf, &inf), Ok(inf));
        assert_eq!(bn254_g1_add(&g, &inf), Ok(g));
        assert_eq!(bn254_g1_add(&inf, &g), Ok(g));
        // r * G == O and (r + 1) * G == G.
        assert_eq!(bn254_g1_mul(&g, &BN254_R_BE), Ok(inf));
        let mut r_plus_1 = BN254_R_BE;
        r_plus_1[31] += 1;
        assert_eq!(bn254_g1_mul(&g, &r_plus_1), Ok(g));
        // 0 * G == O, but 0 * invalid_point MUST fail (point validated first).
        assert_eq!(bn254_g1_mul(&g, &[0u8; 32]), Ok(inf));
        let mut bad = g;
        bad[63] = 3; // (1, 3) is not on y^2 = x^3 + 3
        assert_eq!(bn254_g1_mul(&bad, &[0u8; 32]), Err(PrecompileError::Bn254AffineGFailedToCreate));
    }

    #[test]
    fn gas_boundaries_fail_with_oog_before_point_validation() {
        let bad = [0xffu8; 128];
        assert_eq!(run_bn254_add(&bad, BN254_ADD_GAS - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bn254_add(&bad, BN254_ADD_GAS), PrecompileResult::Failed(Some(_))));
        assert_eq!(run_bn254_mul(&bad, BN254_MUL_GAS - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bn254_mul(&bad, BN254_MUL_GAS), PrecompileResult::Failed(Some(_))));
    }
}
