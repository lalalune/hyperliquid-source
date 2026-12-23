//! Pure-Rust `#![forbid(unsafe_code)]` BLS12-381 381-bit prime field `F_p`
//! (6-limb Montgomery CIOS) and quadratic extension `F_{p^2} = F_p[u] / (u^2 + 1)`.
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - Base field modulus `p` in `.rodata` at `0x943cc4` (48-byte big-endian) and
//!   `0x956940` (6 little-endian `u64` limbs).
//! - Montgomery inverse constant `-p_0^{-1} mod 2^64 = 0x89f3_fffc_fffc_fffd`
//!   (loaded inline across `blst` field arithmetic, e.g. `0x5d17ff2`, `0x5d1ba54`).
//! - EIP-2537 64-byte padded `F_p` encoding (`16` zero bytes `||` `48`-byte BE `< p`,
//!   enforced by `0x5c0b7b0`, `0x5c0b8e0`, `0x5c0f4cd..0x5c0f52a`, `0x5c0f846..0x5c0f93e`).
//! - RFC 9380 `sgn0` parity bit 0 (`0x5d29ee0`, masked with `and $0x1` at `0x5d1b8fb`).

/// BLS12-381 base field prime `p` (381 bits, `p == 3 (mod 4)`), little-endian limbs
/// (`#115` `.rodata` `0x956940`).
pub(crate) const FP_MODULUS: [u64; 6] = [
    0xb9fe_ffff_ffff_aaab,
    0x1eab_fffe_b153_ffff,
    0x6730_d2a0_f6b0_f624,
    0x6477_4b84_f385_12bf,
    0x4b1b_a7b6_434b_acd7,
    0x1a01_11ea_397f_e69a,
];

/// `R = 2^384 mod p` (Montgomery representation of `1`).
const FP_R: [u64; 6] = [
    0x7609_0000_0002_fffd,
    0xebf4_000b_c40c_0002,
    0x5f48_9857_53c7_58ba,
    0x77ce_5853_7052_5745,
    0x5c07_1a97_a256_ec6d,
    0x15f6_5ec3_fa80_e493,
];

/// `R^2 = 2^768 mod p` (conversion factor into Montgomery form).
const FP_R2: [u64; 6] = [
    0xf4df_1f34_1c34_1746,
    0x0a76_e6a6_09d1_04f1,
    0x8de5_476c_4c95_b6d5,
    0x67eb_88a9_939d_83c0,
    0x9a79_3e85_b519_952d,
    0x1198_8fe5_92ca_e3aa,
];

/// `-p[0]^{-1} mod 2^64` (`#115` `0x89f3fffcfffcfffd`).
const FP_INV: u64 = 0x89f3_fffc_fffc_fffd;

/// `p - 2` (Fermat inversion exponent).
const FP_P_MINUS_2: [u64; 6] = [
    0xb9fe_ffff_ffff_aaa9,
    0x1eab_fffe_b153_ffff,
    0x6730_d2a0_f6b0_f624,
    0x6477_4b84_f385_12bf,
    0x4b1b_a7b6_434b_acd7,
    0x1a01_11ea_397f_e69a,
];

/// `(p + 1) / 4` (square root exponent in `F_p`, since `p == 3 (mod 4)`).
const FP_P_PLUS_1_DIV_4: [u64; 6] = [
    0xee7f_bfff_ffff_eaab,
    0x07aa_ffff_ac54_ffff,
    0xd9cc_34a8_3dac_3d89,
    0xd91d_d2e1_3ce1_44af,
    0x92c6_e9ed_90d2_eb35,
    0x0680_447a_8e5f_f9a6,
];

/// `(p - 1) / 2` (threshold for Zcash / EIP-4844 compressed-point lexicographical sign bit).
const FP_P_MINUS_1_DIV_2: [u64; 6] = [
    0xdcff_7fff_ffff_d555,
    0x0f55_ffff_58a9_ffff,
    0xb398_6950_7b58_7b12,
    0xb23b_a5c2_79c2_895f,
    0x258d_d3db_21a5_d66b,
    0x0d00_88f5_1cbf_f34d,
];

/// Element of `F_p` stored in canonical Montgomery form (`[0, p)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fp(pub(crate) [u64; 6]);

impl Fp {
    pub(crate) const ZERO: Self = Self([0; 6]);
    pub(crate) const ONE: Self = Self(FP_R);

    #[inline]
    pub(crate) const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3] | self.0[4] | self.0[5]) == 0
    }

    #[inline]
    pub(crate) fn from_u64(v: u64) -> Self {
        Self(mont_mul([v, 0, 0, 0, 0, 0], FP_R2))
    }

    /// Decode a canonical 48-byte big-endian `F_p` element (`< p`); returns `None` if `>= p`.
    pub(crate) fn from_be_bytes_48_strict(bytes: &[u8; 48]) -> Option<Self> {
        let limbs = limbs_from_be_48(bytes);
        if ge(&limbs, &FP_MODULUS) {
            return None;
        }
        Some(Self(mont_mul(limbs, FP_R2)))
    }

    /// Decode an EIP-2537 64-byte padded `F_p` element: requires top 16 bytes `== 0`
    /// and trailing 48 big-endian bytes `< p`.
    pub(crate) fn from_padded_64_strict(bytes: &[u8; 64]) -> Option<Self> {
        if bytes[..16] != [0u8; 16] {
            return None;
        }
        let mut raw = [0u8; 48];
        raw.copy_from_slice(&bytes[16..64]);
        Self::from_be_bytes_48_strict(&raw)
    }

    /// Convert out of Montgomery form into canonical little-endian limbs `< p`.
    #[inline]
    pub(crate) fn to_limbs(self) -> [u64; 6] {
        mont_mul(self.0, [1, 0, 0, 0, 0, 0])
    }

    /// Serialize canonical `F_p` element (`< p`) as 48 big-endian bytes.
    pub(crate) fn to_be_bytes_48(self) -> [u8; 48] {
        limbs_to_be_48(&self.to_limbs())
    }

    /// Serialize canonical `F_p` element as EIP-2537 64-byte padded encoding (`[0; 16] || be48`).
    pub(crate) fn to_padded_64(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[16..64].copy_from_slice(&self.to_be_bytes_48());
        out
    }

    /// RFC 9380 `sgn0(x) = x mod 2` (`true` iff canonical integer `< p` is odd).
    #[inline]
    pub(crate) fn sgn0(self) -> bool {
        (self.to_limbs()[0] & 1) != 0
    }

    /// Zcash / EIP-4844 lexicographical sign bit: `true` iff canonical `self > (p - 1) / 2`.
    #[inline]
    pub(crate) fn is_lexicographically_largest(self) -> bool {
        gt(&self.to_limbs(), &FP_P_MINUS_1_DIV_2)
    }

    #[inline]
    pub(crate) fn add(self, rhs: Self) -> Self {
        let (s0, c) = adc(self.0[0], rhs.0[0], 0);
        let (s1, c) = adc(self.0[1], rhs.0[1], c);
        let (s2, c) = adc(self.0[2], rhs.0[2], c);
        let (s3, c) = adc(self.0[3], rhs.0[3], c);
        let (s4, c) = adc(self.0[4], rhs.0[4], c);
        let (s5, carry) = adc(self.0[5], rhs.0[5], c);
        let sum = [s0, s1, s2, s3, s4, s5];
        if carry != 0 || ge(&sum, &FP_MODULUS) {
            Self(sub_raw(&sum, &FP_MODULUS))
        } else {
            Self(sum)
        }
    }

    #[inline]
    pub(crate) fn sub(self, rhs: Self) -> Self {
        let (d0, b) = sbb(self.0[0], rhs.0[0], 0);
        let (d1, b) = sbb(self.0[1], rhs.0[1], b);
        let (d2, b) = sbb(self.0[2], rhs.0[2], b);
        let (d3, b) = sbb(self.0[3], rhs.0[3], b);
        let (d4, b) = sbb(self.0[4], rhs.0[4], b);
        let (d5, borrow) = sbb(self.0[5], rhs.0[5], b);
        let diff = [d0, d1, d2, d3, d4, d5];
        if borrow != 0 {
            Self(add_raw(&diff, &FP_MODULUS))
        } else {
            Self(diff)
        }
    }

    #[inline]
    pub(crate) fn neg(self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            Self(sub_raw(&FP_MODULUS, &self.0))
        }
    }

    #[inline]
    pub(crate) fn double(self) -> Self {
        self.add(self)
    }

    #[inline]
    pub(crate) fn triple(self) -> Self {
        self.double().add(self)
    }

    #[inline]
    pub(crate) fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(self.0, rhs.0))
    }

    #[inline]
    pub(crate) fn square(self) -> Self {
        self.mul(self)
    }

    /// Square-and-multiply exponentiation `self^exp mod p` for little-endian `exp`.
    pub(crate) fn pow(self, exp: &[u64; 6]) -> Self {
        let mut acc = Self::ONE;
        let mut started = false;
        for &limb in exp.iter().rev() {
            for bit in (0..64).rev() {
                if started {
                    acc = acc.square();
                }
                if (limb >> bit) & 1 != 0 {
                    acc = if started { acc.mul(self) } else { self };
                    started = true;
                }
            }
        }
        acc
    }

    /// Multiplicative inverse in `F_p` via `self^{p-2}`, returning `None` for zero.
    pub(crate) fn invert(self) -> Option<Self> {
        if self.is_zero() {
            None
        } else {
            Some(self.pow(&FP_P_MINUS_2))
        }
    }

    /// Square root in `F_p` (`p == 3 (mod 4)` -> `self^{(p+1)/4}`), returning `None`
    /// when `self` is a quadratic non-residue.
    pub(crate) fn sqrt(self) -> Option<Self> {
        let cand = self.pow(&FP_P_PLUS_1_DIV_4);
        if cand.square() == self {
            Some(cand)
        } else {
            None
        }
    }
}

/// Quadratic extension field `F_{p^2} = F_p[u] / (u^2 + 1)`, represented as `c0 + c1 * u`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fp2 {
    pub(crate) c0: Fp,
    pub(crate) c1: Fp,
}

impl Fp2 {
    pub(crate) const ZERO: Self = Self {
        c0: Fp::ZERO,
        c1: Fp::ZERO,
    };
    pub(crate) const ONE: Self = Self {
        c0: Fp::ONE,
        c1: Fp::ZERO,
    };

    #[inline]
    pub(crate) const fn new(c0: Fp, c1: Fp) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub(crate) const fn is_zero(self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }

    /// RFC 9380 `sgn0(c0 + c1 * u)`: `sgn0(c0)` when `c0 != 0`, else `sgn0(c1)`
    /// (`#115` `0x5d29ee0..0x5d29fc7`).
    #[inline]
    pub(crate) fn sgn0(self) -> bool {
        if !self.c0.is_zero() {
            self.c0.sgn0()
        } else {
            self.c1.sgn0()
        }
    }

    /// Zcash compressed G2 lexicographical sign bit: checks `c1` first, falling back to `c0`
    /// when `c1 == 0`.
    #[inline]
    pub(crate) fn is_lexicographically_largest(self) -> bool {
        if !self.c1.is_zero() {
            self.c1.is_lexicographically_largest()
        } else {
            self.c0.is_lexicographically_largest()
        }
    }

    /// Multiply by the quadratic/cubic non-residue `1 + u` in `F_{p^2}`:
    /// `(c0 + c1 * u) * (1 + u) = (c0 - c1) + (c0 + c1) * u`.
    #[inline]
    pub(crate) fn mul_by_nonresidue(self) -> Self {
        Self {
            c0: self.c0.sub(self.c1),
            c1: self.c0.add(self.c1),
        }
    }

    /// Multiply `c0 + c1 * u` by a base-field scalar `k in F_p`.
    #[inline]
    pub(crate) fn mul_by_fp(self, k: Fp) -> Self {
        Self {
            c0: self.c0.mul(k),
            c1: self.c1.mul(k),
        }
    }

    #[inline]
    pub(crate) fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.add(rhs.c0),
            c1: self.c1.add(rhs.c1),
        }
    }

    #[inline]
    pub(crate) fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.sub(rhs.c0),
            c1: self.c1.sub(rhs.c1),
        }
    }

    #[inline]
    pub(crate) fn neg(self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
        }
    }

    #[inline]
    pub(crate) fn double(self) -> Self {
        Self {
            c0: self.c0.double(),
            c1: self.c1.double(),
        }
    }

    #[inline]
    pub(crate) fn triple(self) -> Self {
        self.double().add(self)
    }

    #[inline]
    pub(crate) fn conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }

    /// Karatsuba multiplication in `F_p[u] / (u^2 + 1)` (3 `F_p` multiplications).
    #[inline]
    pub(crate) fn mul(self, rhs: Self) -> Self {
        let aa = self.c0.mul(rhs.c0);
        let bb = self.c1.mul(rhs.c1);
        let ab = self.c0.add(self.c1).mul(rhs.c0.add(rhs.c1));
        Self {
            c0: aa.sub(bb),
            c1: ab.sub(aa).sub(bb),
        }
    }

    /// Complex squaring in `F_p[u] / (u^2 + 1)` (2 `F_p` multiplications).
    #[inline]
    pub(crate) fn square(self) -> Self {
        let ab = self.c0.mul(self.c1);
        let c0 = self.c0.add(self.c1).mul(self.c0.sub(self.c1));
        Self {
            c0,
            c1: ab.double(),
        }
    }

    /// Multiplicative inverse in `F_{p^2}`, returning `None` for zero.
    pub(crate) fn invert(self) -> Option<Self> {
        let norm = self.c0.square().add(self.c1.square());
        let inv_norm = norm.invert()?;
        Some(Self {
            c0: self.c0.mul(inv_norm),
            c1: self.c1.neg().mul(inv_norm),
        })
    }

    /// Square root in `F_{p^2}` (`p == 3 (mod 4)`), returning `None` for non-squares.
    pub(crate) fn sqrt(self) -> Option<Self> {
        if self.c1.is_zero() {
            if let Some(r) = self.c0.sqrt() {
                return Some(Self::new(r, Fp::ZERO));
            }
            let r = self.c0.neg().sqrt()?;
            return Some(Self::new(Fp::ZERO, r));
        }

        let norm = self.c0.square().add(self.c1.square());
        let alpha = norm.sqrt()?;
        let two_inv = Fp::from_u64(2).invert()?;

        let delta = self.c0.add(alpha).mul(two_inv);
        let y0 = match delta.sqrt() {
            Some(s) => s,
            None => self.c0.sub(alpha).mul(two_inv).sqrt()?,
        };
        let y1 = self.c1.mul(y0.double().invert()?);
        let cand = Self::new(y0, y1);
        if cand.square() == self {
            Some(cand)
        } else {
            None
        }
    }
}

#[inline]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = (a as u128) + (b as u128) + (carry as u128);
    (sum as u64, (sum >> 64) as u64)
}

#[inline]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let diff = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (diff as u64, (diff >> 127) as u64)
}

#[inline]
fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let prod = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (prod as u64, (prod >> 64) as u64)
}

#[inline]
fn ge(a: &[u64; 6], b: &[u64; 6]) -> bool {
    let mut i = 6;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn gt(a: &[u64; 6], b: &[u64; 6]) -> bool {
    let mut i = 6;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    false
}

#[inline]
fn add_raw(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let (s0, c) = adc(a[0], b[0], 0);
    let (s1, c) = adc(a[1], b[1], c);
    let (s2, c) = adc(a[2], b[2], c);
    let (s3, c) = adc(a[3], b[3], c);
    let (s4, c) = adc(a[4], b[4], c);
    let (s5, _) = adc(a[5], b[5], c);
    [s0, s1, s2, s3, s4, s5]
}

#[inline]
fn sub_raw(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let (d0, br) = sbb(a[0], b[0], 0);
    let (d1, br) = sbb(a[1], b[1], br);
    let (d2, br) = sbb(a[2], b[2], br);
    let (d3, br) = sbb(a[3], b[3], br);
    let (d4, br) = sbb(a[4], b[4], br);
    let (d5, _) = sbb(a[5], b[5], br);
    [d0, d1, d2, d3, d4, d5]
}

/// 6-limb Montgomery CIOS multiplication `a * b * 2^{-384} mod p`.
fn mont_mul(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
    let mut t = [0u64; 8];
    for &ai in &a {
        let mut carry = 0u64;
        for j in 0..6 {
            let (lo, hi) = mac(t[j], ai, b[j], carry);
            t[j] = lo;
            carry = hi;
        }
        let (lo, hi) = adc(t[6], carry, 0);
        t[6] = lo;
        t[7] = hi;

        let m = t[0].wrapping_mul(FP_INV);
        let (_, mut carry) = mac(t[0], m, FP_MODULUS[0], 0);
        for j in 1..6 {
            let (lo, hi) = mac(t[j], m, FP_MODULUS[j], carry);
            t[j - 1] = lo;
            carry = hi;
        }
        let (lo, hi) = adc(t[6], carry, 0);
        t[5] = lo;
        t[6] = t[7].wrapping_add(hi);
        t[7] = 0;
    }

    let res = [t[0], t[1], t[2], t[3], t[4], t[5]];
    if t[6] != 0 || ge(&res, &FP_MODULUS) {
        sub_raw(&res, &FP_MODULUS)
    } else {
        res
    }
}

fn limbs_from_be_48(bytes: &[u8; 48]) -> [u64; 6] {
    let mut out = [0u64; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        let base = (5 - i) * 8;
        *slot = u64::from_be_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]);
    }
    out
}

fn limbs_to_be_48(limbs: &[u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (i, limb) in limbs.iter().enumerate() {
        let base = (5 - i) * 8;
        out[base..base + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp_and_fp2_field_axioms_and_sqrt() {
        assert_eq!(Fp::from_u64(1), Fp::ONE);
        assert_eq!(Fp::from_u64(0), Fp::ZERO);
        let a = Fp::from_u64(0x1234_5678_9abc_def0);
        let b = Fp::from_u64(0xfedc_ba98_7654_3211);
        assert_eq!(a.mul(a.invert().unwrap()), Fp::ONE);
        assert_eq!(a.add(b).sub(b), a);
        assert_eq!(a.square().sqrt().unwrap().square(), a.square());
        assert!(Fp::from_u64(2).sqrt().is_none()); // 2 is a QNR mod BLS12-381 p

        let z = Fp2::new(a, b);
        let z_inv = z.invert().unwrap();
        assert_eq!(z.mul(z_inv), Fp2::ONE);
        let z2 = z.square();
        assert_eq!(z2, z.mul(z));
        assert_eq!(z2.sqrt().unwrap().square(), z2);
        assert_eq!(Fp2::new(Fp::ONE.neg(), Fp::ZERO).sqrt().unwrap().square(), Fp2::new(Fp::ONE.neg(), Fp::ZERO));
    }
}
