//! Pure-Rust `#![forbid(unsafe_code)]` Ethereum `ecrecover` precompile (`0x01`),
//! grounded in node #115 (`revm-precompile` secp256k1).
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - Standard callback & gas check (`0x5c3b530..0x5c3b7fa`, GOT `0x64eaed8`):
//!   fixed `3000` (`0xbb8`) gas, right-pads/truncates input to `128` bytes (`0x80`),
//!   requires `input[32..63] == [0; 31]` and `input[63] in {27, 28}` (returning
//!   `Ok { gas_used: 3000, output: empty }` on invalid `v` or recovery failure).
//! - DefaultCrypto vtable `+0x48` (`0x64bffa8 -> 0x5bed5e0..0x5bed633` -> GOT
//!   `0x64ec318 -> 0x5c1e640..0x5c1ead8`): accepts all `r, s in [1, n - 1]`
//!   (including high-`s` malleable signatures per the Ethereum Yellow Paper),
//!   recovers uncompressed public key `Q`, hashes `Qx || Qy` with Keccak-256,
//!   and emits `[0u8; 12] || hash[12..32]`.
//! - Scaled table (`0x46a0eb0 -> 0x6492f48 (0x6492f30 + 0x18) -> 0x5c3b530`):
//!   divisor `5` (`15_000` gas when scaled precompiles are active).

use crate::field256::{FieldParams, Fp, JacobianPoint};
use crate::interpreter::PrecompileResult;
use crate::keccak256;

/// Fixed gas cost of `ecrecover` (`#115` `0x5c3b542: cmp $0xbb8, %rcx`).
pub const ECRECOVER_GAS: u64 = 3_000;

/// secp256k1 base field prime `p = 2^256 - 2^32 - 977`.
pub(crate) const SECP256K1_P: FieldParams = FieldParams {
    modulus: [
        0xffff_fffe_ffff_fc2f,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    r: [0x0000_0001_0000_03d1, 0, 0, 0],
    r2: [0x0000_07a2_000e_90a1, 1, 0, 0],
    inv: 0xd838_091d_d225_3531,
    m_minus_2: [
        0xffff_fffe_ffff_fc2d,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
};

/// secp256k1 scalar group order `n`.
pub(crate) const SECP256K1_N: FieldParams = FieldParams {
    modulus: [
        0xbfd2_5e8c_d036_4141,
        0xbaae_dce6_af48_a03b,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
    ],
    r: [0x402d_a173_2fc9_bebf, 0x4551_2319_50b7_5fc4, 1, 0],
    r2: [
        0x896c_f214_67d7_d140,
        0x7414_96c2_0e7c_f878,
        0xe697_f5e4_5bcd_07c6,
        0x9d67_1cd5_81c6_9bc5,
    ],
    inv: 0x4b0d_ff66_5588_b13f,
    m_minus_2: [
        0xbfd2_5e8c_d036_413f,
        0xbaae_dce6_af48_a03b,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
    ],
};

/// `(p + 1) / 4` for Tonelli square roots in `F_p` (`p == 3 (mod 4)`).
const SECP256K1_SQRT_EXP: [u64; 4] = [
    0xffff_ffff_bfff_ff0c,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
];

/// secp256k1 generator `G.x` (big-endian).
const SECP256K1_GX_BE: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

/// secp256k1 generator `G.y` (big-endian).
const SECP256K1_GY_BE: [u8; 32] = [
    0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
    0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
];

fn secp256k1_generator() -> JacobianPoint {
    let gx = Fp::from_be_bytes_strict(&SECP256K1_GX_BE, &SECP256K1_P).expect("G.x < p");
    let gy = Fp::from_be_bytes_strict(&SECP256K1_GY_BE, &SECP256K1_P).expect("G.y < p");
    JacobianPoint::from_affine(gx, gy, &SECP256K1_P)
}

/// Recover the 20-byte Ethereum signer address from `(msg_hash, recid, r, s)`.
///
/// Matches `#115` `0x5c3b530 -> 0x5bed5e0 -> 0x5c1e640`:
/// - `recid` must be `0` (`v == 27`) or `1` (`v == 28`).
/// - `r` and `s` must lie strictly in `1..n` (high-`s` signatures are accepted).
/// - Returns `None` if `r^3 + 7` is a quadratic non-residue mod `p` or if the
///   recovered point `Q = r^{-1} * (s * R - z * G)` is the point at infinity.
pub fn recover_address(
    msg_hash: &[u8; 32],
    recid: u8,
    r: &[u8; 32],
    s: &[u8; 32],
) -> Option<[u8; 20]> {
    if recid > 1 {
        return None;
    }
    let r_scalar = Fp::from_be_bytes_strict(r, &SECP256K1_N)?;
    let s_scalar = Fp::from_be_bytes_strict(s, &SECP256K1_N)?;
    if r_scalar.is_zero() || s_scalar.is_zero() {
        return None;
    }

    // Because n < p and 1 <= r < n, r is always a canonical element of F_p.
    let rx = Fp::from_be_bytes_strict(r, &SECP256K1_P)?;
    let seven = Fp::from_u64(7, &SECP256K1_P);
    let rhs = rx.square(&SECP256K1_P).mul(rx, &SECP256K1_P).add(seven, &SECP256K1_P);
    let mut ry = rhs.pow(&SECP256K1_SQRT_EXP, &SECP256K1_P);
    if ry.square(&SECP256K1_P) != rhs {
        return None;
    }
    if (ry.to_limbs(&SECP256K1_P)[0] & 1) != u64::from(recid) {
        ry = ry.neg(&SECP256K1_P);
        if (ry.to_limbs(&SECP256K1_P)[0] & 1) != u64::from(recid) {
            return None;
        }
    }
    let r_pt = JacobianPoint::from_affine(rx, ry, &SECP256K1_P);

    let r_inv = r_scalar.invert(&SECP256K1_N)?;
    let z = Fp::from_be_bytes_reduced(msg_hash, &SECP256K1_N);
    let u1 = z.neg(&SECP256K1_N).mul(r_inv, &SECP256K1_N).to_be_bytes(&SECP256K1_N);
    let u2 = s_scalar.mul(r_inv, &SECP256K1_N).to_be_bytes(&SECP256K1_N);

    let g = secp256k1_generator();
    let q = g
        .scalar_mul(&u1, &SECP256K1_P)
        .add(&r_pt.scalar_mul(&u2, &SECP256K1_P), &SECP256K1_P);
    let (qx, qy) = q.to_affine(&SECP256K1_P)?;

    let mut pubkey = [0u8; 64];
    pubkey[..32].copy_from_slice(&qx.to_be_bytes(&SECP256K1_P));
    pubkey[32..].copy_from_slice(&qy.to_be_bytes(&SECP256K1_P));
    let digest = keccak256(&pubkey);
    let mut address = [0u8; 20];
    address.copy_from_slice(&digest[12..32]);
    Some(address)
}

/// Execute precompile `0x01` (`ecrecover`) matching `#115` `0x5c3b530`.
pub fn run_ecrecover(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < ECRECOVER_GAS {
        return PrecompileResult::OutOfGas;
    }
    let mut padded = [0u8; 128];
    let copy_len = input.len().min(128);
    padded[..copy_len].copy_from_slice(&input[..copy_len]);

    // #115 `0x5c3b650..0x5c3b66f`: v_word[0..31] == 0 and v_word[31] in {27, 28}.
    if padded[32..63] != [0u8; 31] || (padded[63] != 27 && padded[63] != 28) {
        return PrecompileResult::Ok {
            gas_used: ECRECOVER_GAS,
            output: Vec::new(),
        };
    }

    let msg_hash: &[u8; 32] = padded[0..32].try_into().expect("32-byte slice");
    let r: &[u8; 32] = padded[64..96].try_into().expect("32-byte slice");
    let s: &[u8; 32] = padded[96..128].try_into().expect("32-byte slice");
    let recid = padded[63] - 27;

    match recover_address(msg_hash, recid, r, s) {
        Some(address) => {
            let mut out = vec![0u8; 32];
            out[12..32].copy_from_slice(&address);
            PrecompileResult::Ok {
                gas_used: ECRECOVER_GAS,
                output: out,
            }
        }
        None => PrecompileResult::Ok {
            gas_used: ECRECOVER_GAS,
            output: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field256::limbs_to_be;

    #[test]
    fn generator_order_n_times_g_is_infinity() {
        let g = secp256k1_generator();
        let n_be = limbs_to_be(&SECP256K1_N.modulus);
        assert!(g.scalar_mul(&n_be, &SECP256K1_P).is_infinity());
    }

    #[test]
    fn oog_returns_out_of_gas_before_input_checks() {
        assert_eq!(run_ecrecover(&[], ECRECOVER_GAS - 1), PrecompileResult::OutOfGas);
        assert_eq!(
            run_ecrecover(&[], ECRECOVER_GAS),
            PrecompileResult::Ok { gas_used: ECRECOVER_GAS, output: Vec::new() }
        );
    }
}
