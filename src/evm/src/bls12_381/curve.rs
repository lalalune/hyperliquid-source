//! Pure-Rust `#![forbid(unsafe_code)]` BLS12-381 `G1` (`E1: y^2 = x^3 + 4` over `F_p`)
//! and `G2` (`E2: y^2 = x^3 + 4(1 + u)` over `F_{p^2}`) Jacobian arithmetic, fast
//! endomorphism subgroup checks, EIP-2537 encoding/decoding, and Pippenger bucket MSM.
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - G1 decode & subgroup check (`0x5c38d60..0x5c38f63` -> `0x5d1f0e0` on-curve,
//!   `0x5d1f300 -> 0x5d17f60` Bowe fast G1 subgroup check `[x^2]P == (beta^2 * P.x, -P.y)`).
//! - G2 decode & subgroup check (`0x5c38f70..0x5c3928c` -> `0x5d1f690 -> 0x5d184d0`
//!   Scott fast G2 subgroup check `psi(Q) == [x]Q` via Frobenius `0x5d13900` and
//!   `mul_by_|x|` `0x5d18060`).
//! - EIP-2537 Fp2 ordering: `c0 || c1` (real part first, confirmed at `0x5c1d0d1..0x5c1d1d4`).

use super::fp::{Fp, Fp2};
use crate::precompile_error::PrecompileError;

/// `|x| = -x = 0xd201_0000_0001_0000` (BLS12-381 curve seed `x = -0xd201000000010000`).
pub(crate) const BLS12_381_X_ABS: u64 = 0xd201_0000_0001_0000;

/// `beta^2` in Montgomery form (`#115` `0x956c40` squared): non-trivial cube root of unity
/// in `F_p` such that `[x^2]P == (G1_BETA_SQ * P.x, -P.y)` for all `P in G1[r]`.
const G1_BETA_SQ: Fp = Fp([
    0x30f1_361b_798a_64e8,
    0xf3b8_ddab_7ece_5a2a,
    0x16a8_ca3a_c615_77f7,
    0xc26a_2ff8_74fd_029b,
    0x3636_b766_6070_1c6e,
    0x051b_a4ab_241b_6160,
]);

/// Frobenius untwist-Frobenius-twist `x`-factor `(1 + u)^{-(p-1)/3}` in Montgomery form
/// (`#115` `.rodata` `0x9559c0`).
const PSI_X: Fp2 = Fp2::new(
    Fp([0, 0, 0, 0, 0, 0]),
    Fp([
        0x890d_c9e4_8675_45c3,
        0x2af3_2253_3285_a5d5,
        0x5088_0866_309b_7e2c,
        0xa20d_1b8c_7e88_1024,
        0x14e4_f04f_e2db_9068,
        0x14e5_6d3f_1564_853a,
    ]),
);

/// Frobenius untwist-Frobenius-twist `y`-factor `(1 + u)^{-(p-1)/2}` in Montgomery form
/// (`#115` `.rodata` `0x955960`).
const PSI_Y: Fp2 = Fp2::new(
    Fp([
        0x3e2f_585d_a55c_9ad1,
        0x4294_213d_86c1_8183,
        0x3828_44c8_8b62_3732,
        0x92ad_2afd_1910_3e18,
        0x1d79_4e4f_ac7c_f0b9,
        0x0bd5_92fc_7d82_5ec8,
    ]),
    Fp([
        0x7bcf_a7a2_5aa3_0fda,
        0xdc17_dec1_2a92_7e7c,
        0x2f08_8dd8_6b4e_bef1,
        0xd1ca_2087_da74_d4a7,
        0x2da2_5966_96ce_bc1d,
        0x0e2b_7eed_bbfd_87d2,
    ]),
);

/// Standard BLS12-381 `G1` generator in Montgomery form.
const G1_GENERATOR: G1Affine = G1Affine {
    x: Fp([
        0x5cb3_8790_fd53_0c16,
        0x7817_fc67_9976_fff5,
        0x154f_95c7_143b_a1c1,
        0xf0ae_6acd_f3d0_e747,
        0xedce_6ecc_21db_f440,
        0x1201_7741_9e0b_fb75,
    ]),
    y: Fp([
        0xbaac_93d5_0ce7_2271,
        0x8c22_631a_7918_fd8e,
        0xdd59_5f13_5707_25ce,
        0x51ac_5829_5040_5194,
        0x0e1c_8c3f_ad00_59c0,
        0x0bbc_3efc_5008_a26a,
    ]),
    infinity: false,
};

/// Standard BLS12-381 `G2` generator in Montgomery form.
const G2_GENERATOR: G2Affine = G2Affine {
    x: Fp2::new(
        Fp([
            0xf5f2_8fa2_0294_0a10,
            0xb3f5_fb26_87b4_961a,
            0xa1a8_93b5_3e2a_e580,
            0x9894_999d_1a3c_aee9,
            0x6f67_b763_1863_366b,
            0x0581_9192_4350_bcd7,
        ]),
        Fp([
            0xa5a9_c075_9e23_f606,
            0xaaa0_c59d_bccd_60c3,
            0x3bb1_7e18_e286_7806,
            0x1b1a_b6cc_8541_b367,
            0xc2b6_ed0e_f215_8547,
            0x1192_2a09_7360_edf3,
        ]),
    ),
    y: Fp2::new(
        Fp([
            0x4c73_0af8_6049_4c4a,
            0x597c_fa1f_5e36_9c5a,
            0xe7e6_856c_aa0a_635a,
            0xbbef_b5e9_6e0d_495f,
            0x07d3_a975_f0ef_25a2,
            0x0083_fd8e_7e80_dae5,
        ]),
        Fp([
            0xadc0_fc92_df64_b05d,
            0x18aa_270a_2b14_61dc,
            0x86ad_ac6a_3be4_eba0,
            0x7949_5c4e_c93d_a33a,
            0xe717_5850_a43c_caed,
            0x0b2b_c2a1_63de_1bf2,
        ]),
    ),
    infinity: false,
};

/// Affine point on BLS12-381 `E1: y^2 = x^3 + 4`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct G1Affine {
    pub(crate) x: Fp,
    pub(crate) y: Fp,
    pub(crate) infinity: bool,
}

impl G1Affine {
    pub(crate) const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ZERO,
        infinity: true,
    };

    #[inline]
    pub(crate) const fn generator() -> Self {
        G1_GENERATOR
    }

    #[inline]
    pub(crate) const fn new(x: Fp, y: Fp) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }

    pub(crate) fn is_on_curve(x: Fp, y: Fp) -> bool {
        let four = Fp::from_u64(4);
        y.square() == x.square().mul(x).add(four)
    }

    #[inline]
    pub(crate) const fn to_jacobian(self) -> G1Point {
        if self.infinity {
            G1Point::INFINITY
        } else {
            G1Point::from_affine(self.x, self.y)
        }
    }
}

/// Projective Jacobian point `(X, Y, Z)` on BLS12-381 `E1: y^2 = x^3 + 4` (`a = 0`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct G1Point {
    pub(crate) x: Fp,
    pub(crate) y: Fp,
    pub(crate) z: Fp,
}

impl G1Point {
    pub(crate) const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ZERO,
        z: Fp::ZERO,
    };

    #[inline]
    pub(crate) const fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    #[inline]
    pub(crate) const fn from_affine(x: Fp, y: Fp) -> Self {
        Self { x, y, z: Fp::ONE }
    }

    #[inline]
    pub(crate) fn neg(&self) -> Self {
        if self.is_infinity() {
            Self::INFINITY
        } else {
            Self {
                x: self.x,
                y: self.y.neg(),
                z: self.z,
            }
        }
    }

    /// Projective equality check (`X1 * Z2^2 == X2 * Z1^2 && Y1 * Z2^3 == Y2 * Z1^3`).
    pub(crate) fn eq_projective(&self, other: &Self) -> bool {
        if self.is_infinity() {
            return other.is_infinity();
        }
        if other.is_infinity() {
            return false;
        }
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        if self.x.mul(z2z2) != other.x.mul(z1z1) {
            return false;
        }
        self.y.mul(other.z).mul(z2z2) == other.y.mul(self.z).mul(z1z1)
    }

    /// Complete point doubling on `y^2 = x^3 + 4` (`a = 0`, EFD `dbl-2009-l`).
    pub(crate) fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = self.x.add(b).square().sub(a).sub(c).double();
        let e = a.triple();
        let f = e.square();
        let x3 = f.sub(d.double());
        let eight_c = c.double().double().double();
        let y3 = e.mul(d.sub(x3)).sub(eight_c);
        let z3 = self.y.mul(self.z).double();
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete Jacobian + Jacobian point addition (EFD `add-2007-bl`).
    pub(crate) fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = other.x.mul(z1z1);
        let s1 = self.y.mul(other.z).mul(z2z2);
        let s2 = other.y.mul(self.z).mul(z1z1);
        if u1 == u2 {
            return if s1 == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2.sub(u1);
        let i = h.double().square();
        let j = h.mul(i);
        let r = s2.sub(s1).double();
        let v = u1.mul(i);
        let x3 = r.square().sub(j).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(j).double());
        let z3 = self.z.add(other.z).square().sub(z1z1).sub(z2z2).mul(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete Jacobian + Affine mixed addition (EFD `madd-2007-bl`).
    pub(crate) fn add_affine(&self, other: &G1Affine) -> Self {
        if other.infinity {
            return *self;
        }
        if self.is_infinity() {
            return other.to_jacobian();
        }
        let z1z1 = self.z.square();
        let u2 = other.x.mul(z1z1);
        let s2 = other.y.mul(self.z).mul(z1z1);
        if self.x == u2 {
            return if self.y == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2.sub(self.x);
        let hh = h.square();
        let i = hh.double().double();
        let j = h.mul(i);
        let r = s2.sub(self.y).double();
        let v = self.x.mul(i);
        let x3 = r.square().sub(j).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(self.y.mul(j).double());
        let z3 = self.z.add(h).square().sub(z1z1).sub(hh);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Multiply by `|x| = -x = 0xd201_0000_0001_0000` (63 doublings + 5 additions).
    pub(crate) fn mul_by_abs_x(&self) -> Self {
        if self.is_infinity() {
            return Self::INFINITY;
        }
        let mut acc = *self;
        for bit in (0..63).rev() {
            acc = acc.double();
            if (BLS12_381_X_ABS >> bit) & 1 != 0 {
                acc = acc.add(self);
            }
        }
        acc
    }

    /// Bowe fast `G1[r]` subgroup check (`#115` `0x5d17f60`):
    /// `P in G1[r]` iff `[x^2]P == (beta^2 * P.x, -P.y)` (and infinity `O` is in `G1[r]`).
    pub(crate) fn is_in_subgroup(&self) -> bool {
        if self.is_infinity() {
            return true;
        }
        let x2_p = self.mul_by_abs_x().mul_by_abs_x();
        let neg_sigma = Self {
            x: self.x.mul(G1_BETA_SQ),
            y: self.y.neg(),
            z: self.z,
        };
        x2_p.eq_projective(&neg_sigma)
    }

    pub(crate) fn to_affine(self) -> G1Affine {
        let Some(z_inv) = self.z.invert() else {
            return G1Affine::INFINITY;
        };
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(z_inv);
        G1Affine::new(self.x.mul(z_inv2), self.y.mul(z_inv3))
    }
}

/// Decode a Zcash / EIP-4844 48-byte compressed BLS12-381 G1 point (`#115` `blst_p1_uncompress`).
///
/// Enforces:
/// - compression flag (bit 7 = `0x80`) MUST be set;
/// - infinity flag (bit 6 = `0x40`) requires bit 5 (`0x20`) and all remaining bits to be zero;
/// - canonical `x < p`, quadratic residue `x^3 + 4`, lexicographical sign bit 5 (`0x20`),
///   and optional `G1[r]` subgroup membership.
pub(crate) fn decode_g1_compressed(bytes: &[u8; 48], subgroup_check: bool) -> Option<G1Affine> {
    let flags = bytes[0];
    let c_flag = (flags & 0x80) != 0;
    let b_flag = (flags & 0x40) != 0;
    let a_flag = (flags & 0x20) != 0;

    if !c_flag {
        return None;
    }
    if b_flag {
        if (flags & 0x3f) != 0 || bytes[1..].iter().any(|&b| b != 0) {
            return None;
        }
        return Some(G1Affine::INFINITY);
    }

    let mut x_bytes = *bytes;
    x_bytes[0] &= 0x1f;
    let x = Fp::from_be_bytes_48_strict(&x_bytes)?;
    let rhs = x.square().mul(x).add(Fp::from_u64(4));
    let mut y = rhs.sqrt()?;
    if y.is_zero() && a_flag {
        return None;
    }
    if y.is_lexicographically_largest() != a_flag {
        y = y.neg();
    }
    let pt = G1Affine::new(x, y);
    if subgroup_check && !pt.to_jacobian().is_in_subgroup() {
        return None;
    }
    Some(pt)
}

/// Decode a 128-byte EIP-2537 G1 point (`x[64] || y[64]`), enforcing zero top-16 padding,
/// canonical `< p`, on-curve (treating all-zero `(0, 0)` as infinity), and optional `G1[r]`
/// subgroup membership (`#115` `0x5c0b7b0`, `0x5c38d60`).
pub(crate) fn decode_g1(bytes: &[u8; 128], subgroup_check: bool) -> Result<G1Affine, PrecompileError> {
    let mut x_buf = [0u8; 64];
    let mut y_buf = [0u8; 64];
    x_buf.copy_from_slice(&bytes[0..64]);
    y_buf.copy_from_slice(&bytes[64..128]);

    let x = field(&x_buf)?;
    let y = field(&y_buf)?;

    if x.is_zero() && y.is_zero() {
        return Ok(G1Affine::INFINITY);
    }
    if !G1Affine::is_on_curve(x, y) {
        return Err(PrecompileError::Bls12381G1NotOnCurve);
    }
    let pt = G1Affine::new(x, y);
    if subgroup_check && !pt.to_jacobian().is_in_subgroup() {
        return Err(PrecompileError::Bls12381G1NotInSubgroup);
    }
    Ok(pt)
}

/// The 16 leading bytes of each 64-byte field element are 0. #115 checks this before it reads any
/// element: for both points of an addition, for each pair of an MSM, for all pairs of a pairing.
pub(crate) fn check_padding(elements: &[u8]) -> Result<(), PrecompileError> {
    if elements.chunks(64).any(|element| element[..16] != [0; 16]) {
        return Err(PrecompileError::Bls12381FpPaddingInvalid);
    }
    Ok(())
}

/// A padded element below `p`.
pub(crate) fn field(bytes: &[u8; 64]) -> Result<Fp, PrecompileError> {
    check_padding(bytes)?;
    Fp::from_padded_64_strict(bytes).ok_or(PrecompileError::NonCanonicalFp)
}

/// Encode a G1 point as 128-byte EIP-2537 output (`[0; 128]` for infinity).
pub(crate) fn encode_g1(pt: G1Point) -> [u8; 128] {
    let aff = pt.to_affine();
    if aff.infinity {
        return [0u8; 128];
    }
    let mut out = [0u8; 128];
    out[0..64].copy_from_slice(&aff.x.to_padded_64());
    out[64..128].copy_from_slice(&aff.y.to_padded_64());
    out
}

/// Pippenger bucket multi-scalar multiplication `sum_i scalars[i] * points[i]` in `G1`
/// for arbitrary 256-bit unsigned big-endian scalars.
pub(crate) fn g1_msm(points: &[G1Affine], scalars: &[[u8; 32]]) -> G1Point {
    debug_assert_eq!(points.len(), scalars.len());
    let k = points.len();
    if k == 0 {
        return G1Point::INFINITY;
    }
    let c: usize = if k < 32 {
        4
    } else if k < 128 {
        6
    } else {
        8
    };
    let num_buckets = (1usize << c) - 1;
    let num_windows = 256usize.div_ceil(c);
    let mut buckets = vec![G1Point::INFINITY; num_buckets];
    let mut acc = G1Point::INFINITY;

    for win in (0..num_windows).rev() {
        if !acc.is_infinity() {
            for _ in 0..c {
                acc = acc.double();
            }
        }
        buckets.fill(G1Point::INFINITY);
        let bit_offset = win * c;
        for (pt, scalar) in points.iter().zip(scalars.iter()) {
            if pt.infinity {
                continue;
            }
            let w = get_scalar_window(scalar, bit_offset, c);
            if w != 0 {
                let idx = (w as usize) - 1;
                buckets[idx] = buckets[idx].add_affine(pt);
            }
        }
        let mut running = G1Point::INFINITY;
        let mut window_sum = G1Point::INFINITY;
        for b in buckets.iter().rev() {
            running = running.add(b);
            window_sum = window_sum.add(&running);
        }
        acc = acc.add(&window_sum);
    }
    acc
}

/// Affine point on BLS12-381 `E2: y^2 = x^3 + 4(1 + u)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct G2Affine {
    pub(crate) x: Fp2,
    pub(crate) y: Fp2,
    pub(crate) infinity: bool,
}

impl G2Affine {
    pub(crate) const INFINITY: Self = Self {
        x: Fp2::ZERO,
        y: Fp2::ZERO,
        infinity: true,
    };

    #[inline]
    pub(crate) const fn generator() -> Self {
        G2_GENERATOR
    }

    #[inline]
    pub(crate) fn neg(self) -> Self {
        if self.infinity {
            Self::INFINITY
        } else {
            Self::new(self.x, self.y.neg())
        }
    }

    #[inline]
    pub(crate) const fn new(x: Fp2, y: Fp2) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }

    pub(crate) fn is_on_curve(x: Fp2, y: Fp2) -> bool {
        let four = Fp::from_u64(4);
        let b2 = Fp2::new(four, four);
        y.square() == x.square().mul(x).add(b2)
    }

    #[inline]
    pub(crate) const fn to_jacobian(self) -> G2Point {
        if self.infinity {
            G2Point::INFINITY
        } else {
            G2Point::from_affine(self.x, self.y)
        }
    }
}

/// Projective Jacobian point `(X, Y, Z)` on BLS12-381 `E2: y^2 = x^3 + 4(1 + u)` (`a = 0`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct G2Point {
    pub(crate) x: Fp2,
    pub(crate) y: Fp2,
    pub(crate) z: Fp2,
}

impl G2Point {
    pub(crate) const INFINITY: Self = Self {
        x: Fp2::ZERO,
        y: Fp2::ZERO,
        z: Fp2::ZERO,
    };

    #[inline]
    pub(crate) const fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    #[inline]
    pub(crate) const fn from_affine(x: Fp2, y: Fp2) -> Self {
        Self {
            x,
            y,
            z: Fp2::ONE,
        }
    }

    #[inline]
    pub(crate) fn neg(&self) -> Self {
        if self.is_infinity() {
            Self::INFINITY
        } else {
            Self {
                x: self.x,
                y: self.y.neg(),
                z: self.z,
            }
        }
    }

    pub(crate) fn eq_projective(&self, other: &Self) -> bool {
        if self.is_infinity() {
            return other.is_infinity();
        }
        if other.is_infinity() {
            return false;
        }
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        if self.x.mul(z2z2) != other.x.mul(z1z1) {
            return false;
        }
        self.y.mul(other.z).mul(z2z2) == other.y.mul(self.z).mul(z1z1)
    }

    /// Complete point doubling on `y^2 = x^3 + 4(1 + u)` (`a = 0`, EFD `dbl-2009-l`).
    pub(crate) fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = self.x.add(b).square().sub(a).sub(c).double();
        let e = a.triple();
        let f = e.square();
        let x3 = f.sub(d.double());
        let eight_c = c.double().double().double();
        let y3 = e.mul(d.sub(x3)).sub(eight_c);
        let z3 = self.y.mul(self.z).double();
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete Jacobian + Jacobian point addition (EFD `add-2007-bl`).
    pub(crate) fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = other.x.mul(z1z1);
        let s1 = self.y.mul(other.z).mul(z2z2);
        let s2 = other.y.mul(self.z).mul(z1z1);
        if u1 == u2 {
            return if s1 == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2.sub(u1);
        let i = h.double().square();
        let j = h.mul(i);
        let r = s2.sub(s1).double();
        let v = u1.mul(i);
        let x3 = r.square().sub(j).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(j).double());
        let z3 = self.z.add(other.z).square().sub(z1z1).sub(z2z2).mul(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete Jacobian + Affine mixed addition (EFD `madd-2007-bl`).
    pub(crate) fn add_affine(&self, other: &G2Affine) -> Self {
        if other.infinity {
            return *self;
        }
        if self.is_infinity() {
            return other.to_jacobian();
        }
        let z1z1 = self.z.square();
        let u2 = other.x.mul(z1z1);
        let s2 = other.y.mul(self.z).mul(z1z1);
        if self.x == u2 {
            return if self.y == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2.sub(self.x);
        let hh = h.square();
        let i = hh.double().double();
        let j = h.mul(i);
        let r = s2.sub(self.y).double();
        let v = self.x.mul(i);
        let x3 = r.square().sub(j).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(self.y.mul(j).double());
        let z3 = self.z.add(h).square().sub(z1z1).sub(hh);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Untwist-Frobenius-twist endomorphism `psi(X, Y, Z)` on `E2` (`#115` `0x5d13900`).
    ///
    /// In Jacobian coordinates: `(conj(X) * psi_x, conj(Y) * psi_y, conj(Z))`,
    /// preserving `(X / Z^2, Y / Z^3) -> (conj(x) * psi_x, conj(y) * psi_y)`.
    pub(crate) fn psi(&self) -> Self {
        if self.is_infinity() {
            return Self::INFINITY;
        }
        Self {
            x: self.x.conjugate().mul(PSI_X),
            y: self.y.conjugate().mul(PSI_Y),
            z: self.z.conjugate(),
        }
    }

    /// Multiply by `|x| = -x = 0xd201_0000_0001_0000` (`#115` `0x5d18060`).
    pub(crate) fn mul_by_abs_x(&self) -> Self {
        if self.is_infinity() {
            return Self::INFINITY;
        }
        let mut acc = *self;
        for bit in (0..63).rev() {
            acc = acc.double();
            if (BLS12_381_X_ABS >> bit) & 1 != 0 {
                acc = acc.add(self);
            }
        }
        acc
    }

    /// Scott fast `G2[r]` subgroup check (`#115` `0x5d184d0`):
    /// `Q in G2[r]` iff `psi(Q) == [x]Q` (equivalently `[-x]Q == -psi(Q)`),
    /// and infinity `O` is in `G2[r]`.
    pub(crate) fn is_in_subgroup(&self) -> bool {
        if self.is_infinity() {
            return true;
        }
        let psi_q = self.psi();
        let x_q = self.mul_by_abs_x().neg();
        psi_q.eq_projective(&x_q)
    }

    pub(crate) fn to_affine(self) -> G2Affine {
        let Some(z_inv) = self.z.invert() else {
            return G2Affine::INFINITY;
        };
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(z_inv);
        G2Affine::new(self.x.mul(z_inv2), self.y.mul(z_inv3))
    }
}

/// Decode a Zcash / EIP-4844 96-byte compressed BLS12-381 G2 point (`x_c1[48] || x_c0[48]`,
/// `#115` `0x5bee426` `blst_p2_uncompress`).
pub(crate) fn decode_g2_compressed(bytes: &[u8; 96], subgroup_check: bool) -> Option<G2Affine> {
    let flags = bytes[0];
    let c_flag = (flags & 0x80) != 0;
    let b_flag = (flags & 0x40) != 0;
    let a_flag = (flags & 0x20) != 0;

    if !c_flag {
        return None;
    }
    if b_flag {
        if (flags & 0x3f) != 0 || bytes[1..].iter().any(|&b| b != 0) {
            return None;
        }
        return Some(G2Affine::INFINITY);
    }

    let mut x1_bytes = [0u8; 48];
    let mut x0_bytes = [0u8; 48];
    x1_bytes.copy_from_slice(&bytes[0..48]);
    x0_bytes.copy_from_slice(&bytes[48..96]);
    x1_bytes[0] &= 0x1f;

    let x0 = Fp::from_be_bytes_48_strict(&x0_bytes)?;
    let x1 = Fp::from_be_bytes_48_strict(&x1_bytes)?;
    let x = Fp2::new(x0, x1);
    let four = Fp::from_u64(4);
    let rhs = x.square().mul(x).add(Fp2::new(four, four));
    let mut y = rhs.sqrt()?;
    if y.is_zero() && a_flag {
        return None;
    }
    if y.is_lexicographically_largest() != a_flag {
        y = y.neg();
    }
    let pt = G2Affine::new(x, y);
    if subgroup_check && !pt.to_jacobian().is_in_subgroup() {
        return None;
    }
    Some(pt)
}

/// Decode a 256-byte EIP-2537 G2 point (`x_c0[64] || x_c1[64] || y_c0[64] || y_c1[64]`),
/// enforcing zero top-16 padding per coordinate, canonical `< p`, on-curve (treating all-zero
/// as infinity), and optional `G2[r]` subgroup membership (`#115` `0x5c0b8e0`, `0x5c38f70`).
pub(crate) fn decode_g2(bytes: &[u8; 256], subgroup_check: bool) -> Result<G2Affine, PrecompileError> {
    let mut c = [[0u8; 64]; 4];
    for (i, slot) in c.iter_mut().enumerate() {
        slot.copy_from_slice(&bytes[i * 64..(i + 1) * 64]);
    }
    let x0 = field(&c[0])?;
    let x1 = field(&c[1])?;
    let y0 = field(&c[2])?;
    let y1 = field(&c[3])?;

    let x = Fp2::new(x0, x1);
    let y = Fp2::new(y0, y1);
    if x.is_zero() && y.is_zero() {
        return Ok(G2Affine::INFINITY);
    }
    if !G2Affine::is_on_curve(x, y) {
        return Err(PrecompileError::Bls12381G2NotOnCurve);
    }
    let pt = G2Affine::new(x, y);
    if subgroup_check && !pt.to_jacobian().is_in_subgroup() {
        return Err(PrecompileError::Bls12381G2NotInSubgroup);
    }
    Ok(pt)
}

/// Encode a G2 point as 256-byte EIP-2537 output (`x_c0 || x_c1 || y_c0 || y_c1`,
/// all-zero for infinity).
pub(crate) fn encode_g2(pt: G2Point) -> [u8; 256] {
    let aff = pt.to_affine();
    if aff.infinity {
        return [0u8; 256];
    }
    let mut out = [0u8; 256];
    out[0..64].copy_from_slice(&aff.x.c0.to_padded_64());
    out[64..128].copy_from_slice(&aff.x.c1.to_padded_64());
    out[128..192].copy_from_slice(&aff.y.c0.to_padded_64());
    out[192..256].copy_from_slice(&aff.y.c1.to_padded_64());
    out
}

/// Pippenger bucket multi-scalar multiplication `sum_i scalars[i] * points[i]` in `G2`
/// for arbitrary 256-bit unsigned big-endian scalars.
pub(crate) fn g2_msm(points: &[G2Affine], scalars: &[[u8; 32]]) -> G2Point {
    debug_assert_eq!(points.len(), scalars.len());
    let k = points.len();
    if k == 0 {
        return G2Point::INFINITY;
    }
    let c: usize = if k < 32 {
        4
    } else if k < 128 {
        6
    } else {
        8
    };
    let num_buckets = (1usize << c) - 1;
    let num_windows = 256usize.div_ceil(c);
    let mut buckets = vec![G2Point::INFINITY; num_buckets];
    let mut acc = G2Point::INFINITY;

    for win in (0..num_windows).rev() {
        if !acc.is_infinity() {
            for _ in 0..c {
                acc = acc.double();
            }
        }
        buckets.fill(G2Point::INFINITY);
        let bit_offset = win * c;
        for (pt, scalar) in points.iter().zip(scalars.iter()) {
            if pt.infinity {
                continue;
            }
            let w = get_scalar_window(scalar, bit_offset, c);
            if w != 0 {
                let idx = (w as usize) - 1;
                buckets[idx] = buckets[idx].add_affine(pt);
            }
        }
        let mut running = G2Point::INFINITY;
        let mut window_sum = G2Point::INFINITY;
        for b in buckets.iter().rev() {
            running = running.add(b);
            window_sum = window_sum.add(&running);
        }
        acc = acc.add(&window_sum);
    }
    acc
}

/// Extract `width` bits (1..=8) starting at LSB bit index `bit_offset` from a
/// 32-byte big-endian unsigned integer.
#[inline]
fn get_scalar_window(scalar_be: &[u8; 32], bit_offset: usize, width: usize) -> u16 {
    let mut val = 0u16;
    for b in 0..width {
        let pos = bit_offset + b;
        if pos >= 256 {
            break;
        }
        let byte_idx = 31 - (pos / 8);
        let bit_idx = pos % 8;
        if (scalar_be[byte_idx] >> bit_idx) & 1 != 0 {
            val |= 1u16 << b;
        }
    }
    val
}
