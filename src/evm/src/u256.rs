//! 256-bit unsigned integer used by the HyperEVM interpreter (`revm` uses `ruint::U256`;
//! the node #115 build links `ruint`, see `RE-002-i3929-revm-alloy-ruint-tls-census`).
//!
//! This is an independently authored, dependency-free implementation of the EVM word
//! arithmetic (modular 2^256) so that `src/evm` keeps zero registry dependencies.

#![allow(clippy::should_implement_trait, clippy::needless_range_loop)]

use core::cmp::Ordering;

/// Little-endian limbs (`limbs[0]` is the least significant).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct U256(pub [u64; 4]);

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => {}
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub const fn from_u64(v: u64) -> Self {
        U256([v, 0, 0, 0])
    }

    pub const fn from_u128(v: u128) -> Self {
        U256([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub const fn is_zero(&self) -> bool {
        self.0[0] | self.0[1] | self.0[2] | self.0[3] == 0
    }

    /// The value if it fits in a `u64`.
    pub const fn to_u64(&self) -> Option<u64> {
        if self.0[1] | self.0[2] | self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }

    pub const fn to_u128(&self) -> Option<u128> {
        if self.0[2] | self.0[3] == 0 {
            Some(self.0[0] as u128 | ((self.0[1] as u128) << 64))
        } else {
            None
        }
    }

    /// Saturating conversion to `usize` (values above `u64::MAX` saturate).
    pub fn saturating_usize(&self) -> usize {
        match self.to_u64() {
            Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
            None => usize::MAX,
        }
    }

    pub fn from_be_bytes(b: [u8; 32]) -> Self {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let off = 24 - i * 8;
            *limb = u64::from_be_bytes(b[off..off + 8].try_into().unwrap());
        }
        U256(l)
    }

    /// Big-endian bytes, left-padded from a slice of at most 32 bytes.
    pub fn from_be_slice(b: &[u8]) -> Self {
        debug_assert!(b.len() <= 32);
        let mut w = [0u8; 32];
        w[32 - b.len()..].copy_from_slice(b);
        Self::from_be_bytes(w)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let off = 24 - i * 8;
            out[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn from_address(a: &[u8; 20]) -> Self {
        Self::from_be_slice(a)
    }

    /// Low 20 bytes as an address.
    pub fn to_address(&self) -> [u8; 20] {
        let w = self.to_be_bytes();
        let mut a = [0u8; 20];
        a.copy_from_slice(&w[12..]);
        a
    }

    pub fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    pub fn bits(&self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return i * 64 + 64 - self.0[i].leading_zeros() as usize;
            }
        }
        0
    }

    /// Number of significant bytes (`EXP` gas).
    pub fn byte_len(&self) -> usize {
        self.bits().div_ceil(8)
    }

    pub fn overflowing_add(self, o: Self) -> (Self, bool) {
        let mut r = [0u64; 4];
        let mut carry = false;
        for i in 0..4 {
            let (a, c1) = self.0[i].overflowing_add(o.0[i]);
            let (b, c2) = a.overflowing_add(carry as u64);
            r[i] = b;
            carry = c1 || c2;
        }
        (U256(r), carry)
    }

    pub fn wrapping_add(self, o: Self) -> Self {
        self.overflowing_add(o).0
    }

    pub fn checked_add(self, o: Self) -> Option<Self> {
        let (r, c) = self.overflowing_add(o);
        (!c).then_some(r)
    }

    pub fn overflowing_sub(self, o: Self) -> (Self, bool) {
        let mut r = [0u64; 4];
        let mut borrow = false;
        for i in 0..4 {
            let (a, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (b, b2) = a.overflowing_sub(borrow as u64);
            r[i] = b;
            borrow = b1 || b2;
        }
        (U256(r), borrow)
    }

    pub fn wrapping_sub(self, o: Self) -> Self {
        self.overflowing_sub(o).0
    }

    pub fn checked_sub(self, o: Self) -> Option<Self> {
        let (r, b) = self.overflowing_sub(o);
        (!b).then_some(r)
    }

    pub fn wrapping_neg(self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }

    /// Full 512-bit product as 8 little-endian limbs.
    fn widening_mul(self, o: Self) -> [u64; 8] {
        let mut r = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let cur = r[i + j] as u128 + (self.0[i] as u128) * (o.0[j] as u128) + carry;
                r[i + j] = cur as u64;
                carry = cur >> 64;
            }
            r[i + 4] = carry as u64;
        }
        r
    }

    pub fn wrapping_mul(self, o: Self) -> Self {
        let w = self.widening_mul(o);
        U256([w[0], w[1], w[2], w[3]])
    }

    pub fn overflowing_mul(self, o: Self) -> (Self, bool) {
        let w = self.widening_mul(o);
        (U256([w[0], w[1], w[2], w[3]]), w[4..].iter().any(|&l| l != 0))
    }

    pub fn checked_mul(self, o: Self) -> Option<Self> {
        let (r, c) = self.overflowing_mul(o);
        (!c).then_some(r)
    }

    pub fn shl(self, n: usize) -> Self {
        if n >= 256 {
            return Self::ZERO;
        }
        let limbs = n / 64;
        let bits = n % 64;
        let mut r = [0u64; 4];
        for i in (limbs..4).rev() {
            let mut v = self.0[i - limbs] << bits;
            if bits > 0 && i > limbs {
                v |= self.0[i - limbs - 1] >> (64 - bits);
            }
            r[i] = v;
        }
        U256(r)
    }

    pub fn shr(self, n: usize) -> Self {
        if n >= 256 {
            return Self::ZERO;
        }
        let limbs = n / 64;
        let bits = n % 64;
        let mut r = [0u64; 4];
        for i in 0..(4 - limbs) {
            let mut v = self.0[i + limbs] >> bits;
            if bits > 0 && i + limbs + 1 < 4 {
                v |= self.0[i + limbs + 1] << (64 - bits);
            }
            r[i] = v;
        }
        U256(r)
    }

    /// Arithmetic shift right (`SAR`).
    pub fn sar(self, n: usize) -> Self {
        let neg = self.is_negative();
        if n >= 256 {
            return if neg { Self::MAX } else { Self::ZERO };
        }
        let shifted = self.shr(n);
        if neg && n > 0 {
            shifted | Self::MAX.shl(256 - n)
        } else {
            shifted
        }
    }

    pub fn is_negative(&self) -> bool {
        self.0[3] >> 63 == 1
    }

    /// Unsigned division and remainder; division by zero yields `(0, 0)` as in the EVM.
    pub fn div_rem(self, d: Self) -> (Self, Self) {
        if d.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        if self < d {
            return (Self::ZERO, self);
        }
        if let (Some(a), Some(b)) = (self.to_u128(), d.to_u128()) {
            return (Self::from_u128(a / b), Self::from_u128(a % b));
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..self.bits()).rev() {
            r = r.shl(1);
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= d {
                r = r.wrapping_sub(d);
                q.0[i / 64] |= 1u64 << (i % 64);
            }
        }
        (q, r)
    }

    pub fn sdiv(self, d: Self) -> Self {
        if d.is_zero() {
            return Self::ZERO;
        }
        let (an, bn) = (self.is_negative(), d.is_negative());
        let a = if an { self.wrapping_neg() } else { self };
        let b = if bn { d.wrapping_neg() } else { d };
        let q = a.div_rem(b).0;
        if an != bn {
            q.wrapping_neg()
        } else {
            q
        }
    }

    pub fn smod(self, d: Self) -> Self {
        if d.is_zero() {
            return Self::ZERO;
        }
        let an = self.is_negative();
        let a = if an { self.wrapping_neg() } else { self };
        let b = if d.is_negative() { d.wrapping_neg() } else { d };
        let r = a.div_rem(b).1;
        if an {
            r.wrapping_neg()
        } else {
            r
        }
    }

    /// Signed less-than (`SLT`).
    pub fn slt(self, o: Self) -> bool {
        match (self.is_negative(), o.is_negative()) {
            (true, false) => true,
            (false, true) => false,
            _ => self < o,
        }
    }

    fn add_mod_reduced(a: Self, b: Self, m: Self) -> Self {
        let (s, carry) = a.overflowing_add(b);
        if carry || s >= m {
            s.wrapping_sub(m)
        } else {
            s
        }
    }

    /// `(a + b) mod m` over the exact (257-bit) sum; `m == 0` yields zero.
    pub fn add_mod(self, b: Self, m: Self) -> Self {
        if m.is_zero() {
            return Self::ZERO;
        }
        Self::add_mod_reduced(self.div_rem(m).1, b.div_rem(m).1, m)
    }

    /// `(a * b) mod m` over the exact (512-bit) product; `m == 0` yields zero.
    pub fn mul_mod(self, b: Self, m: Self) -> Self {
        if m.is_zero() {
            return Self::ZERO;
        }
        let a = self.div_rem(m).1;
        let b = b.div_rem(m).1;
        let mut acc = Self::ZERO;
        for i in (0..b.bits()).rev() {
            acc = Self::add_mod_reduced(acc, acc, m);
            if b.bit(i) {
                acc = Self::add_mod_reduced(acc, a, m);
            }
        }
        acc
    }

    pub fn pow(self, mut e: Self) -> Self {
        let mut base = self;
        let mut r = Self::ONE;
        while !e.is_zero() {
            if e.0[0] & 1 == 1 {
                r = r.wrapping_mul(base);
            }
            base = base.wrapping_mul(base);
            e = e.shr(1);
        }
        r
    }

    /// `SIGNEXTEND`: extend the sign of byte `b` (counted from the least significant).
    pub fn sign_extend(self, b: Self) -> Self {
        match b.to_u64() {
            Some(b) if b < 31 => {
                let bit = (b as usize) * 8 + 7;
                let mask = Self::ONE.shl(bit + 1).wrapping_sub(Self::ONE);
                if self.bit(bit) {
                    self | !mask
                } else {
                    self & mask
                }
            }
            _ => self,
        }
    }

    /// `BYTE`: byte `i` counted from the most significant.
    pub fn byte(self, i: Self) -> Self {
        match i.to_u64() {
            Some(i) if i < 32 => Self::from_u64(self.to_be_bytes()[i as usize] as u64),
            _ => Self::ZERO,
        }
    }
}

impl core::ops::BitAnd for U256 {
    type Output = Self;
    fn bitand(self, o: Self) -> Self {
        U256([self.0[0] & o.0[0], self.0[1] & o.0[1], self.0[2] & o.0[2], self.0[3] & o.0[3]])
    }
}

impl core::ops::BitOr for U256 {
    type Output = Self;
    fn bitor(self, o: Self) -> Self {
        U256([self.0[0] | o.0[0], self.0[1] | o.0[1], self.0[2] | o.0[2], self.0[3] | o.0[3]])
    }
}

impl core::ops::BitXor for U256 {
    type Output = Self;
    fn bitxor(self, o: Self) -> Self {
        U256([self.0[0] ^ o.0[0], self.0[1] ^ o.0[1], self.0[2] ^ o.0[2], self.0[3] ^ o.0[3]])
    }
}

impl core::ops::Not for U256 {
    type Output = Self;
    fn not(self) -> Self {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    #[test]
    fn add_sub_wrap() {
        assert_eq!(U256::MAX.wrapping_add(U256::ONE), U256::ZERO);
        assert_eq!(U256::ZERO.wrapping_sub(U256::ONE), U256::MAX);
        assert_eq!(U256([u64::MAX, 0, 0, 0]).wrapping_add(U256::ONE), U256([0, 1, 0, 0]));
        assert!(U256::MAX.checked_add(U256::ONE).is_none());
    }

    #[test]
    fn mul_div_roundtrip() {
        let a = U256([0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210, 0x1111, 0]);
        let b = U256([0xdead_beef, 0x42, 0, 0]);
        let p = a.wrapping_mul(b);
        let (q, r) = p.div_rem(b);
        assert_eq!(q, a);
        assert_eq!(r, U256::ZERO);
        assert_eq!(a.div_rem(U256::ZERO), (U256::ZERO, U256::ZERO));
        // 2^255 * 2 overflows to zero
        assert_eq!(U256::ONE.shl(255).wrapping_mul(u(2)), U256::ZERO);
        assert!(U256::ONE.shl(255).checked_mul(u(2)).is_none());
    }

    #[test]
    fn shifts() {
        assert_eq!(U256::ONE.shl(255).shr(255), U256::ONE);
        assert_eq!(U256::ONE.shl(256), U256::ZERO);
        assert_eq!(U256::MAX.shr(4).0[3], u64::MAX >> 4);
        assert_eq!(U256::MAX.sar(300), U256::MAX);
        assert_eq!(U256::ONE.shl(255).sar(255), U256::MAX);
        assert_eq!(u(8).sar(2), u(2));
        assert_eq!(U256::ONE.shl(64), U256([0, 1, 0, 0]));
        assert_eq!(U256([0, 1, 0, 0]).shr(64), U256::ONE);
    }

    #[test]
    fn signed_ops() {
        let m1 = U256::MAX; // -1
        let m2 = U256::MAX.wrapping_sub(U256::ONE);
        assert_eq!(m2.sdiv(m1), u(2));
        assert_eq!(u(7).sdiv(m2), U256::MAX.wrapping_sub(u(2))); // 7 / -2 = -3
        assert_eq!(m2.smod(u(3)), m2.wrapping_neg().smod(u(3)).wrapping_neg());
        assert_eq!(u(7).smod(m2), u(1));
        assert!(m1.slt(u(0)));
        assert!(!u(0).slt(m1));
        // MIN / -1 == MIN (overflow wraps)
        let min = U256::ONE.shl(255);
        assert_eq!(min.sdiv(m1), min);
    }

    #[test]
    fn addmod_mulmod_exact_wide() {
        assert_eq!(U256::MAX.add_mod(U256::MAX, u(10)), u(0)); // (2^256-1)*2 = ...30 mod 10
        assert_eq!(U256::MAX.add_mod(u(2), u(2)), u(1));
        // (2^256-1)^2 mod (2^256-1) = 0 and mod 2^255 stuff
        assert_eq!(U256::MAX.mul_mod(U256::MAX, U256::MAX), u(0));
        assert_eq!(u(10).mul_mod(u(10), u(8)), u(4));
        let m = U256([u64::MAX, u64::MAX, u64::MAX, 0]);
        // (2^256-1) mod (2^192-1) = 2^64-1; its square is 2^128 - 2^65 + 1 < m.
        let expect = U256::ONE.shl(128).wrapping_sub(U256::ONE.shl(65)).wrapping_add(U256::ONE);
        assert_eq!(U256::MAX.mul_mod(U256::MAX, m), expect);
        assert_eq!(u(5).mul_mod(u(5), U256::ZERO), U256::ZERO);
        assert_eq!(u(5).add_mod(u(5), U256::ZERO), U256::ZERO);
    }

    #[test]
    fn exp_signextend_byte() {
        assert_eq!(u(2).pow(u(255)), U256::ONE.shl(255));
        assert_eq!(u(2).pow(u(256)), U256::ZERO);
        assert_eq!(u(3).pow(u(0)), U256::ONE);
        assert_eq!(u(0xff).sign_extend(u(0)), U256::MAX);
        assert_eq!(u(0x7f).sign_extend(u(0)), u(0x7f));
        assert_eq!(u(0x1ff).sign_extend(u(0)), U256::MAX);
        assert_eq!(u(0xff).sign_extend(u(31)), u(0xff));
        let mut b = [0u8; 32];
        b[0] = 0xab;
        b[31] = 0xcd;
        let w = U256::from_be_bytes(b);
        assert_eq!(w.byte(u(0)), u(0xab));
        assert_eq!(w.byte(u(31)), u(0xcd));
        assert_eq!(w.byte(u(32)), U256::ZERO);
        assert_eq!(u(256).byte_len(), 2);
        assert_eq!(U256::ZERO.byte_len(), 0);
    }

    #[test]
    fn byte_roundtrip() {
        let a = U256([1, 2, 3, 4]);
        assert_eq!(U256::from_be_bytes(a.to_be_bytes()), a);
        assert_eq!(U256::from_address(&[0x11; 20]).to_address(), [0x11; 20]);
        assert!(u(1) < u(2));
        assert!(U256([0, 0, 0, 1]) > U256([u64::MAX, u64::MAX, u64::MAX, 0]));
    }
}
