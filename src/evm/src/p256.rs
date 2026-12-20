//! Pure-Rust `#![forbid(unsafe_code)]` EIP-7951 `P256VERIFY` precompile (`0x0100`,
//! secp256r1 / NIST P-256 ECDSA verification), grounded in node #115 (`revm-precompile`).
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - Spec activation (`Precompiles::new` `0x5c18c60..0x5c1a09d`, `SpecId -> PrecompileSpecId`
//!   LUTs `0x7a1784` at `0x38be800..0x38bebe6` and `0x606f1f` at `0x2a6b7a0..0x2a6b875`):
//!   `Prague` (`PrecompileSpecId::PRAGUE = 5`) exits at `0x5c1979c..0x5c197ac` before adding
//!   `0x0100`; both `Osaka` (`revm 0x0d -> 6`) and `Amsterdam` (`revm 0x0e -> 6`) install the
//!   static `Precompile` at `0x64c0998..0x64c09d0` (`id = 0x12`, `addr = 0x00..0100`,
//!   relocation `0x64c09b0 -> 0x5c1ede0`), fitting inside the inline lookup array (`<= 0x12b`
//!   at `0x5c19acb`).
//! - Scaling (`0x46a0eb0..0x46a0fa1`, `0x6492f30..0x6493048`): strictly 7 entries
//!   (`0x01`, `0x05..=0x0a`). `0x0100` is **unscaled** even when scaled precompiles are active.
//! - Precompile wrapper (`0x5c1ede0..0x5c1ef47`): checks `gas_limit >= 6900` (`0x1af4` at
//!   `0x5c1edf8`) **before** input length (`cmp $0xa0, %rdx` at `0x5c1ee28`, exact `160` bytes).
//!   Returns `OutOfGas` if `gas_limit < 6900`; returns `Ok { gas_used: 6900, output: [] }` on
//!   bad input length or invalid signature/public key; returns
//!   `Ok { gas_used: 6900, output: [0; 31] || [1] }` on valid signature (`0x5c1ee75..0x5c1ee9c`).
//! - Verification backend (`DefaultCrypto` vtable `0x64bff60 + 0x60 = 0x64bffc0 -> 0x5bed640..0x5bed64f`
//!   -> GOT `0x64ec320 -> 0x5c1eae0..0x5c1edda`):
//!   - `0x5c168b0..0x5c16d4c` (`Signature::from_slice`): requires `1 <= r < n` and `1 <= s < n`
//!     with **no** low-`s` rejection (malleable high-`s` signatures are accepted per EIP-7951).
//!   - `0x5c386f0..0x5c38865` (SEC1 uncompressed `0x04 || qx || qy` pubkey decode): requires
//!     `qx < p`, `qy < p`, `qy^2 == qx^3 - 3*qx + b (mod p)`, and not infinity.
//!   - `0x5c3be70..0x5c3c36e` (`verify_prehashed`, embedded generator `G` at `0x943e40..0x943ea0`):
//!     reduces `msg_hash mod n`, computes `w = s^{-1} mod n`, `u1 = (msg_hash mod n) * w mod n`,
//!     `u2 = r * w mod n`, `R = u1 * G + u2 * Q`; rejects `R == O`; accepts iff `R.x mod n == r`.

use crate::field256::{FieldParams, Fp};
use crate::interpreter::PrecompileResult;
use crate::Address;

/// EIP-7951 `P256VERIFY` precompile address (`0x0000...0100`), active on Osaka and Amsterdam
/// (`#115` `0x64c0998..0x64c09d0`, `0x5c18c60..0x5c1a09d`).
pub const P256VERIFY_ADDRESS: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00,
];

/// Fixed gas cost of `P256VERIFY` (`#115` `0x5c1edf8: cmp $0x1af4, %rcx`, `0x5c1eecd: mov $0x1af4, %eax`).
pub const P256VERIFY_GAS: u64 = 6_900;

/// Exact input length in bytes: `hash[32] || r[32] || s[32] || qx[32] || qy[32]`
/// (`#115` `0x5c1ee28: cmp $0xa0, %rdx`).
pub const P256VERIFY_INPUT_LEN: usize = 160;

/// NIST P-256 (`secp256r1`) base field prime
/// `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
pub(crate) const P256_P: FieldParams = FieldParams {
    modulus: [
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ],
    r: [
        0x0000_0000_0000_0001,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_fffe,
    ],
    r2: [
        0x0000_0000_0000_0003,
        0xffff_fffb_ffff_ffff,
        0xffff_ffff_ffff_fffe,
        0x0000_0004_ffff_fffd,
    ],
    inv: 0x0000_0000_0000_0001,
    m_minus_2: [
        0xffff_ffff_ffff_fffd,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ],
};

/// NIST P-256 (`secp256r1`) subgroup order `n` (prime, cofactor `h = 1`).
pub(crate) const P256_N: FieldParams = FieldParams {
    modulus: [
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ],
    r: [
        0x0c46_353d_039c_daaf,
        0x4319_0552_58e8_617b,
        0x0000_0000_0000_0000,
        0x0000_0000_ffff_ffff,
    ],
    r2: [
        0x8324_4c95_be79_eea2,
        0x4699_799c_49bd_6fa6,
        0x2845_b239_2b6b_ec59,
        0x66e1_2d94_f3d9_5620,
    ],
    inv: 0xccd1_c8aa_ee00_bc4f,
    m_minus_2: [
        0xf3b9_cac2_fc63_254f,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ],
};

/// Curve constant `b` of `y^2 = x^3 - 3x + b (mod p)` (FIPS 186-4, big-endian).
const P256_B_BE: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];

/// Base point generator `G.x` (FIPS 186-4, big-endian; matches `#115` `0x943e40`).
const P256_GX_BE: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];

/// Base point generator `G.y` (FIPS 186-4, big-endian; matches `#115` `0x943e60`).
const P256_GY_BE: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

/// Projective Jacobian point `(X, Y, Z)` on NIST P-256 (`y^2 = x^3 - 3x + b`, `a = -3`),
/// representing affine `(X / Z^2, Y / Z^3)` when `Z != 0` and the point at infinity `O`
/// when `Z == 0`.
#[derive(Clone, Copy, Debug)]
struct P256Point {
    x: Fp,
    y: Fp,
    z: Fp,
}

impl P256Point {
    const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ZERO,
        z: Fp::ZERO,
    };

    #[inline]
    const fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    #[inline]
    const fn from_affine(x: Fp, y: Fp) -> Self {
        Self {
            x,
            y,
            z: Fp::one(&P256_P),
        }
    }

    /// Complete point doubling on `y^2 = x^3 - 3x + b` (`a = -3`, EFD `dbl-2001-b`).
    fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let p = &P256_P;
        let delta = self.z.square(p);
        let gamma = self.y.square(p);
        let beta = self.x.mul(gamma, p);
        let alpha = self.x.sub(delta, p).mul(self.x.add(delta, p), p).triple(p);
        let beta4 = beta.double(p).double(p);
        let beta8 = beta4.double(p);
        let x3 = alpha.square(p).sub(beta8, p);
        let z3 = self
            .y
            .add(self.z, p)
            .square(p)
            .sub(gamma, p)
            .sub(delta, p);
        let gamma2_8 = gamma.square(p).double(p).double(p).double(p);
        let y3 = alpha.mul(beta4.sub(x3, p), p).sub(gamma2_8, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete point addition on `y^2 = x^3 - 3x + b` (EFD `add-2007-bl`),
    /// handling `O + Q`, `P + O`, `P == Q`, and `P == -Q`.
    fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let p = &P256_P;
        let z1z1 = self.z.square(p);
        let z2z2 = other.z.square(p);
        let u1 = self.x.mul(z2z2, p);
        let u2 = other.x.mul(z1z1, p);
        let s1 = self.y.mul(other.z, p).mul(z2z2, p);
        let s2 = other.y.mul(self.z, p).mul(z1z1, p);
        if u1 == u2 {
            return if s1 == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2.sub(u1, p);
        let i = h.double(p).square(p);
        let j = h.mul(i, p);
        let r = s2.sub(s1, p).double(p);
        let v = u1.mul(i, p);
        let x3 = r.square(p).sub(j, p).sub(v.double(p), p);
        let y3 = r.mul(v.sub(x3, p), p).sub(s1.mul(j, p).double(p), p);
        let z3 = self
            .z
            .add(other.z, p)
            .square(p)
            .sub(z1z1, p)
            .sub(z2z2, p)
            .mul(h, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Simultaneous double-scalar multiplication `u1 * g + u2 * q` via Shamir's trick
    /// for 256-bit big-endian unsigned scalars `u1_be` and `u2_be`.
    fn mul_add(u1_be: &[u8; 32], g: &Self, u2_be: &[u8; 32], q: &Self) -> Self {
        let g_plus_q = g.add(q);
        let mut acc = Self::INFINITY;
        for i in 0..32 {
            let b1 = u1_be[i];
            let b2 = u2_be[i];
            for bit in (0..8).rev() {
                if !acc.is_infinity() {
                    acc = acc.double();
                }
                match ((b1 >> bit) & 1, (b2 >> bit) & 1) {
                    (1, 0) => acc = acc.add(g),
                    (0, 1) => acc = acc.add(q),
                    (1, 1) => acc = acc.add(&g_plus_q),
                    _ => {}
                }
            }
        }
        acc
    }

    /// Recover canonical affine `x = X / Z^2 (mod p)`, or `None` for the point at infinity.
    fn to_affine_x(self) -> Option<Fp> {
        let z_inv = self.z.invert(&P256_P)?;
        Some(self.x.mul(z_inv.square(&P256_P), &P256_P))
    }
}

fn p256_generator() -> P256Point {
    let gx = Fp::from_be_bytes_strict(&P256_GX_BE, &P256_P).expect("P256 G.x < p");
    let gy = Fp::from_be_bytes_strict(&P256_GY_BE, &P256_P).expect("P256 G.y < p");
    P256Point::from_affine(gx, gy)
}

fn is_on_curve(x: Fp, y: Fp) -> bool {
    let p = &P256_P;
    let b = Fp::from_be_bytes_strict(&P256_B_BE, p).expect("P256 b < p");
    let lhs = y.square(p);
    let rhs = x.square(p).mul(x, p).sub(x.triple(p), p).add(b, p);
    lhs == rhs
}

/// Verify an ECDSA signature `(r, s)` over 32-byte `msg_hash` against uncompressed
/// secp256r1 public key `(qx, qy)`.
///
/// Matches `#115` `0x5c1eae0` (`0x5c168b0`, `0x5c386f0`, `0x5c3be70`):
/// - Rejects `r == 0`, `r >= n`, `s == 0`, `s >= n`.
/// - Accepts malleable high-`s` signatures (`n/2 < s < n`) per EIP-7951.
/// - Rejects `qx >= p`, `qy >= p`, `(0, 0)`, and points off `y^2 = x^3 - 3x + b (mod p)`.
/// - Reduces `msg_hash mod n`, computes `R = u1 * G + u2 * Q`, rejects `R == O`, and
///   returns `(R.x mod n) == r`.
pub fn verify_p256_sig(
    msg_hash: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    qx: &[u8; 32],
    qy: &[u8; 32],
) -> bool {
    let Some(r_scalar) = Fp::from_be_bytes_strict(r, &P256_N) else {
        return false;
    };
    let Some(s_scalar) = Fp::from_be_bytes_strict(s, &P256_N) else {
        return false;
    };
    if r_scalar.is_zero() || s_scalar.is_zero() {
        return false;
    }

    let Some(px) = Fp::from_be_bytes_strict(qx, &P256_P) else {
        return false;
    };
    let Some(py) = Fp::from_be_bytes_strict(qy, &P256_P) else {
        return false;
    };
    // Because b != 0 mod p, (0, 0) also fails this curve equation cleanly.
    if !is_on_curve(px, py) {
        return false;
    }

    let Some(s_inv) = s_scalar.invert(&P256_N) else {
        return false;
    };
    let z = Fp::from_be_bytes_reduced(msg_hash, &P256_N);
    let u1 = z.mul(s_inv, &P256_N).to_be_bytes(&P256_N);
    let u2 = r_scalar.mul(s_inv, &P256_N).to_be_bytes(&P256_N);

    let g = p256_generator();
    let q = P256Point::from_affine(px, py);
    let r_pt = P256Point::mul_add(&u1, &g, &u2, &q);
    let Some(rx) = r_pt.to_affine_x() else {
        return false;
    };

    let rx_mod_n = Fp::from_be_bytes_reduced(&rx.to_be_bytes(&P256_P), &P256_N);
    rx_mod_n == r_scalar
}

/// Execute EIP-7951 `P256VERIFY` precompile (`0x0100`, `#115` `0x5c1ede0..0x5c1ef47`).
///
/// - Checks `gas_limit >= 6900` (`0x1af4`) before checking input length.
/// - Requires exact length `160` (`0xa0`) bytes: `hash[32] || r[32] || s[32] || qx[32] || qy[32]`.
/// - On wrong length or invalid signature/key, succeeds consuming `6900` gas with empty output.
/// - On valid signature, succeeds consuming `6900` gas with 32-byte big-endian `1`.
pub fn run_p256verify(input: &[u8], gas_limit: u64) -> PrecompileResult {
    if gas_limit < P256VERIFY_GAS {
        return PrecompileResult::OutOfGas;
    }
    if input.len() != P256VERIFY_INPUT_LEN {
        return PrecompileResult::Ok {
            gas_used: P256VERIFY_GAS,
            output: Vec::new(),
        };
    }

    let mut msg_hash = [0u8; 32];
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    let mut qx = [0u8; 32];
    let mut qy = [0u8; 32];
    msg_hash.copy_from_slice(&input[0..32]);
    r.copy_from_slice(&input[32..64]);
    s.copy_from_slice(&input[64..96]);
    qx.copy_from_slice(&input[96..128]);
    qy.copy_from_slice(&input[128..160]);

    if verify_p256_sig(&msg_hash, &r, &s, &qx, &qy) {
        let mut output = vec![0u8; 32];
        output[31] = 1;
        PrecompileResult::Ok {
            gas_used: P256VERIFY_GAS,
            output,
        }
    } else {
        PrecompileResult::Ok {
            gas_used: P256VERIFY_GAS,
            output: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_on_curve_and_has_order_n() {
        let gx = Fp::from_be_bytes_strict(&P256_GX_BE, &P256_P).unwrap();
        let gy = Fp::from_be_bytes_strict(&P256_GY_BE, &P256_P).unwrap();
        assert!(is_on_curve(gx, gy));
        assert!(!is_on_curve(Fp::ZERO, Fp::ZERO));

        // (n - 1) * G + G == O and (n - 1) * G == -G (same x, negated y).
        let g = p256_generator();
        let n_minus_1: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x50,
        ];
        let zero = [0u8; 32];
        let one = {
            let mut b = [0u8; 32];
            b[31] = 1;
            b
        };
        let neg_g = P256Point::mul_add(&n_minus_1, &g, &zero, &P256Point::INFINITY);
        assert_eq!(neg_g.to_affine_x(), Some(gx));
        let sum = P256Point::mul_add(&n_minus_1, &g, &one, &g);
        assert!(sum.is_infinity());
    }
}
