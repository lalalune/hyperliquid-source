// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use std::hash::{BuildHasherDefault, Hasher};
pub type FxHashMap<K, V> = std::collections::HashMap<K, V, BuildHasherDefault<SiteHasher>>;
#[derive(Default)]
pub struct SiteHasher(u64);
#[inline]
fn fold(x: u64, y: u64) -> u64 {
    let product = u128::from(x) * u128::from(y);
    product as u64 ^ (product >> 64) as u64
}
#[inline]
fn word(data: &[u8]) -> u64 {
    u64::from_le_bytes(data[..8].try_into().unwrap())
}
impl Hasher for SiteHasher {
    #[inline]
    fn write(&mut self, s: &[u8]) {
        let n = s.len();
        let (mut a, mut b) = (0x243f6a8885a308d3u64, 0x13198a2e03707344u64);
        if n <= 16 {
            if n >= 8 {
                a ^= word(s);
                b ^= word(&s[n - 8..]);
            } else if n >= 4 {
                a ^= u32::from_le_bytes(s[..4].try_into().unwrap()) as u64;
                b ^= u32::from_le_bytes(s[n - 4..].try_into().unwrap()) as u64;
            } else if n > 0 {
                let (first, middle, last) = (s[0], s[n / 2], s[n - 1]);
                a ^= first as u64;
                b ^= (middle as u64) | ((last as u64) << 8);
            }
        } else {
            let mut i = 0;
            while i < n - 16 {
                let x = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
                let y = u64::from_le_bytes(s[i + 8..i + 16].try_into().unwrap());
                (a, b) = (b, fold(a ^ x, y ^ 0xa4093822299f31d0));
                i += 16;
            }
            a ^= word(&s[n - 16..]);
            b ^= word(&s[n - 8..]);
        }
        self.write_u64(fold(a, b) ^ n as u64);
    }
    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = self.0.wrapping_add(v).wrapping_mul(0xf1357aea2e62a9c5)
    }
    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v.into())
    }
    #[inline]
    fn write_u8(&mut self, v: u8) {
        self.write_u64(v.into())
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0.rotate_left(20)
    }
}
