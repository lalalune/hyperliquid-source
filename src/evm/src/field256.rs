//! Pure-Rust `#![forbid(unsafe_code)]` 256-bit prime field (Montgomery CIOS)
//! and short-Weierstrass (`y^2 = x^3 + b`, `a = 0`) Jacobian elliptic-curve
//! arithmetic shared by `0x01` (`ecrecover` on secp256k1) and `0x06`/`0x07`
//! (`ecAdd`/`ecMul` on BN254 G1).

/// Parameters for a 256-bit odd prime field `F_M` in 4-limb Montgomery form
/// (`R = 2^256 mod M`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FieldParams {
    /// Prime modulus `M` in little-endian 64-bit limbs.
    pub(crate) modulus: [u64; 4],
    /// `R mod M = 2^256 mod M` (Montgomery representation of `1`).
    pub(crate) r: [u64; 4],
    /// `R^2 mod M = 2^512 mod M` (conversion factor into Montgomery form).
    pub(crate) r2: [u64; 4],
    /// `-M[0]^{-1} mod 2^64`.
    pub(crate) inv: u64,
    /// `M - 2` in little-endian 64-bit limbs (for Fermat inversion `a^{M-2}`).
    pub(crate) m_minus_2: [u64; 4],
}

/// Element of `F_M` stored in canonical Montgomery form (`[0, M)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fp(pub(crate) [u64; 4]);

impl Fp {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);

    #[inline]
    pub(crate) const fn one(p: &FieldParams) -> Self {
        Self(p.r)
    }

    #[inline]
    pub(crate) const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub(crate) fn from_u64(v: u64, p: &FieldParams) -> Self {
        Self(mont_mul([v, 0, 0, 0], p.r2, p))
    }

    /// Decode canonical little-endian limbs `< M` into Montgomery form; returns `None` if `>= M`.
    pub(crate) fn from_limbs_strict(limbs: [u64; 4], p: &FieldParams) -> Option<Self> {
        if ge(&limbs, &p.modulus) {
            return None;
        }
        Some(Self(mont_mul(limbs, p.r2, p)))
    }

    /// Decode a big-endian 32-byte canonical field element; returns `None` if `>= M`.
    pub(crate) fn from_be_bytes_strict(bytes: &[u8; 32], p: &FieldParams) -> Option<Self> {
        Self::from_limbs_strict(limbs_from_be(bytes), p)
    }

    /// Decode an arbitrary big-endian 32-byte unsigned integer reduced modulo `M`.
    pub(crate) fn from_be_bytes_reduced(bytes: &[u8; 32], p: &FieldParams) -> Self {
        let mut limbs = limbs_from_be(bytes);
        while ge(&limbs, &p.modulus) {
            limbs = sub_raw(&limbs, &p.modulus);
        }
        Self(mont_mul(limbs, p.r2, p))
    }

    /// Convert out of Montgomery form into canonical little-endian 64-bit limbs `< M`.
    #[inline]
    pub(crate) fn to_limbs(self, p: &FieldParams) -> [u64; 4] {
        mont_mul(self.0, [1, 0, 0, 0], p)
    }

    /// Serialize canonical field element (`< M`) as 32 big-endian bytes.
    pub(crate) fn to_be_bytes(self, p: &FieldParams) -> [u8; 32] {
        limbs_to_be(&self.to_limbs(p))
    }

    #[inline]
    pub(crate) fn add(self, rhs: Self, p: &FieldParams) -> Self {
        let (s0, c) = adc(self.0[0], rhs.0[0], 0);
        let (s1, c) = adc(self.0[1], rhs.0[1], c);
        let (s2, c) = adc(self.0[2], rhs.0[2], c);
        let (s3, carry) = adc(self.0[3], rhs.0[3], c);
        let sum = [s0, s1, s2, s3];
        if carry != 0 || ge(&sum, &p.modulus) {
            Self(sub_raw(&sum, &p.modulus))
        } else {
            Self(sum)
        }
    }

    #[inline]
    pub(crate) fn sub(self, rhs: Self, p: &FieldParams) -> Self {
        let (d0, b) = sbb(self.0[0], rhs.0[0], 0);
        let (d1, b) = sbb(self.0[1], rhs.0[1], b);
        let (d2, b) = sbb(self.0[2], rhs.0[2], b);
        let (d3, borrow) = sbb(self.0[3], rhs.0[3], b);
        let diff = [d0, d1, d2, d3];
        if borrow != 0 {
            Self(add_raw(&diff, &p.modulus))
        } else {
            Self(diff)
        }
    }

    #[inline]
    pub(crate) fn neg(self, p: &FieldParams) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            Self(sub_raw(&p.modulus, &self.0))
        }
    }

    #[inline]
    pub(crate) fn double(self, p: &FieldParams) -> Self {
        self.add(self, p)
    }

    #[inline]
    pub(crate) fn triple(self, p: &FieldParams) -> Self {
        self.double(p).add(self, p)
    }

    #[inline]
    pub(crate) fn mul(self, rhs: Self, p: &FieldParams) -> Self {
        Self(mont_mul(self.0, rhs.0, p))
    }

    #[inline]
    pub(crate) fn square(self, p: &FieldParams) -> Self {
        self.mul(self, p)
    }

    /// Square-and-multiply exponentiation `self^exp mod M`, where `exp` is in
    /// little-endian 64-bit limbs.
    pub(crate) fn pow(self, exp: &[u64; 4], p: &FieldParams) -> Self {
        let mut acc = Self::one(p);
        let mut started = false;
        for &limb in exp.iter().rev() {
            for bit in (0..64).rev() {
                if started {
                    acc = acc.square(p);
                }
                if (limb >> bit) & 1 != 0 {
                    acc = if started { acc.mul(self, p) } else { self };
                    started = true;
                }
            }
        }
        acc
    }

    /// Multiplicative inverse in `F_M` via Fermat's Little Theorem (`self^{M-2}`),
    /// returning `None` for zero.
    pub(crate) fn invert(self, p: &FieldParams) -> Option<Self> {
        if self.is_zero() {
            None
        } else {
            Some(self.pow(&p.m_minus_2, p))
        }
    }
}

/// Projective Jacobian point `(X, Y, Z)` on `y^2 = x^3 + b` (`a = 0`), representing
/// affine `(X / Z^2, Y / Z^3)` when `Z != 0` and the point at infinity `O` when `Z == 0`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct JacobianPoint {
    pub(crate) x: Fp,
    pub(crate) y: Fp,
    pub(crate) z: Fp,
}

impl JacobianPoint {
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
    pub(crate) const fn from_affine(x: Fp, y: Fp, p: &FieldParams) -> Self {
        Self { x, y, z: Fp::one(p) }
    }

    /// Complete point doubling on `y^2 = x^3 + b` (`a = 0`, EFD `dbl-2009-l`).
    pub(crate) fn double(&self, p: &FieldParams) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let a = self.x.square(p);
        let b = self.y.square(p);
        let c = b.square(p);
        let d = self.x.add(b, p).square(p).sub(a, p).sub(c, p).double(p);
        let e = a.triple(p);
        let f = e.square(p);
        let x3 = f.sub(d.double(p), p);
        let eight_c = c.double(p).double(p).double(p);
        let y3 = e.mul(d.sub(x3, p), p).sub(eight_c, p);
        let z3 = self.y.mul(self.z, p).double(p);
        Self { x: x3, y: y3, z: z3 }
    }

    /// Complete point addition on `y^2 = x^3 + b` (`a = 0`, EFD `add-2007-bl`),
    /// explicitly handling `O + Q`, `P + O`, `P == Q`, and `P == -Q`.
    pub(crate) fn add(&self, other: &Self, p: &FieldParams) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let z1z1 = self.z.square(p);
        let z2z2 = other.z.square(p);
        let u1 = self.x.mul(z2z2, p);
        let u2 = other.x.mul(z1z1, p);
        let s1 = self.y.mul(other.z, p).mul(z2z2, p);
        let s2 = other.y.mul(self.z, p).mul(z1z1, p);
        if u1 == u2 {
            return if s1 == s2 {
                self.double(p)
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
        let z3 = self.z.add(other.z, p).square(p).sub(z1z1, p).sub(z2z2, p).mul(h, p);
        Self { x: x3, y: y3, z: z3 }
    }

    /// Binary double-and-add scalar multiplication `scalar * self` for any
    /// 256-bit unsigned big-endian `scalar`.
    pub(crate) fn scalar_mul(&self, scalar_be: &[u8; 32], p: &FieldParams) -> Self {
        if self.is_infinity() {
            return Self::INFINITY;
        }
        let mut acc = Self::INFINITY;
        for &byte in scalar_be {
            for bit in (0..8).rev() {
                if !acc.is_infinity() {
                    acc = acc.double(p);
                }
                if (byte >> bit) & 1 != 0 {
                    acc = acc.add(self, p);
                }
            }
        }
        acc
    }

    /// Convert back to canonical affine `(x, y)`, or `None` for the point at infinity.
    pub(crate) fn to_affine(self, p: &FieldParams) -> Option<(Fp, Fp)> {
        let z_inv = self.z.invert(p)?;
        let z_inv2 = z_inv.square(p);
        let z_inv3 = z_inv2.mul(z_inv, p);
        Some((self.x.mul(z_inv2, p), self.y.mul(z_inv3, p)))
    }
}

#[inline]
pub(crate) fn limbs_from_be(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ]
}

#[inline]
pub(crate) fn limbs_to_be(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

#[inline]
const fn ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    let mut i = 4;
    while i > 0 {
        i -= 1;
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
    }
    true
}

#[inline]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = (a as u128) + (b as u128) + (carry as u128);
    (sum as u64, (sum >> 64) as u64)
}

#[inline]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let diff = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (diff as u64, (diff >> 127) as u64)
}

#[inline]
const fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let prod = (acc as u128) + (a as u128) * (b as u128) + (carry as u128);
    (prod as u64, (prod >> 64) as u64)
}

#[inline]
const fn add_raw(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (s0, c) = adc(a[0], b[0], 0);
    let (s1, c) = adc(a[1], b[1], c);
    let (s2, c) = adc(a[2], b[2], c);
    let (s3, _) = adc(a[3], b[3], c);
    [s0, s1, s2, s3]
}

#[inline]
const fn sub_raw(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (d0, b0) = sbb(a[0], b[0], 0);
    let (d1, b1) = sbb(a[1], b[1], b0);
    let (d2, b2) = sbb(a[2], b[2], b1);
    let (d3, _) = sbb(a[3], b[3], b2);
    [d0, d1, d2, d3]
}

/// 4-limb Montgomery CIOS multiplication valid for every odd 256-bit modulus `M < 2^256`,
/// including moduli with bit 255 set (such as secp256k1 `p` and `n`).
fn mont_mul(a: [u64; 4], b: [u64; 4], p: &FieldParams) -> [u64; 4] {
    let mut t = [0u64; 5];
    for ai in a {
        let (v0, c) = mac(t[0], ai, b[0], 0);
        let (v1, c) = mac(t[1], ai, b[1], c);
        let (v2, c) = mac(t[2], ai, b[2], c);
        let (v3, c) = mac(t[3], ai, b[3], c);
        let (v4, c5) = t[4].overflowing_add(c);

        let q = v0.wrapping_mul(p.inv);
        let (_, c) = mac(v0, q, p.modulus[0], 0);
        let (w0, c) = mac(v1, q, p.modulus[1], c);
        let (w1, c) = mac(v2, q, p.modulus[2], c);
        let (w2, c) = mac(v3, q, p.modulus[3], c);
        let sum = (v4 as u128) + (c as u128) + ((u128::from(c5)) << 64);

        t[0] = w0;
        t[1] = w1;
        t[2] = w2;
        t[3] = sum as u64;
        t[4] = (sum >> 64) as u64;
    }
    let raw = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || ge(&raw, &p.modulus) {
        sub_raw(&raw, &p.modulus)
    } else {
        raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn254::BN254_P;
    use crate::ecrecover::{SECP256K1_N, SECP256K1_P};

    fn check_field_axioms(p: &FieldParams) {
        // (-M[0] * inv) mod 2^64 == 1  <=>  (M[0] * inv) mod 2^64 == u64::MAX
        assert_eq!(p.modulus[0].wrapping_mul(p.inv), u64::MAX);

        let zero = Fp::ZERO;
        let one = Fp::one(p);
        assert_eq!(one.to_limbs(p), [1, 0, 0, 0]);
        assert_eq!(zero.to_limbs(p), [0, 0, 0, 0]);
        assert!(zero.invert(p).is_none());
        assert_eq!(one.invert(p), Some(one));

        // m - 1 = -1 in F_M; (-1)^2 == 1, (-1) + 1 == 0, (-1) + (-1) == -2.
        let neg_one = one.neg(p);
        assert_eq!(neg_one.to_limbs(p), sub_raw(&p.modulus, &[1, 0, 0, 0]));
        assert_eq!(neg_one.mul(neg_one, p), one);
        assert_eq!(neg_one.add(one, p), zero);
        assert_eq!(neg_one.invert(p), Some(neg_one));

        // Strict decode rejects M and M + 1, accepts M - 1.
        let m_bytes = limbs_to_be(&p.modulus);
        assert!(Fp::from_be_bytes_strict(&m_bytes, p).is_none());
        assert_eq!(Fp::from_be_bytes_reduced(&m_bytes, p), zero);
        let m_minus_1 = limbs_to_be(&sub_raw(&p.modulus, &[1, 0, 0, 0]));
        assert_eq!(Fp::from_be_bytes_strict(&m_minus_1, p), Some(neg_one));

        // Arbitrary elements satisfy a * a^{-1} == 1 and distributive law.
        let a = Fp::from_be_bytes_reduced(&[0xab; 32], p);
        let b = Fp::from_be_bytes_reduced(&[0xcd; 32], p);
        let c = Fp::from_be_bytes_reduced(&[0xef; 32], p);
        assert_eq!(a.mul(a.invert(p).unwrap(), p), one);
        assert_eq!(a.mul(b.add(c, p), p), a.mul(b, p).add(a.mul(c, p), p));
        assert_eq!(a.sub(b, p).add(b, p), a);
    }

    #[test]
    fn montgomery_field_axioms_hold_for_secp256k1_and_bn254_primes() {
        check_field_axioms(&SECP256K1_P);
        check_field_axioms(&SECP256K1_N);
        check_field_axioms(&BN254_P);
    }
}
