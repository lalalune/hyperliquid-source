#![forbid(unsafe_code)]
//! Half-open ranges of 20-byte deployment addresses at #115 VA 0x4200d90.
use std::ops::Range;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Family {
    P20,
    P30,
    P31,
    P32,
    P40,
    P50,
}
use Family::*;

impl Family {
    pub(crate) fn prefix(self) -> u8 {
        match self {
            P20 => 0x20,
            P30 => 0x30,
            P31 => 0x31,
            P32 => 0x32,
            P40 => 0x40,
            P50 => 0x50,
        }
    }

    pub(crate) fn limits(self) -> Range<u64> {
        match self {
            P20 | P32 | P50 => 0..99_999,
            P30 | P31 => 0..1_000_000,
            P40 => 1..2_000,
        }
    }

    pub(crate) fn key(self, index: u64) -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[0] = self.prefix();
        bytes[12..].copy_from_slice(&index.to_be_bytes());
        bytes
    }

    #[inline(always)]
    fn endpoint(tag: u8, n: u64) -> [u8; 20] {
        let mut b = [0; 20];
        b[0] = tag;
        b[12..].copy_from_slice(&n.to_be_bytes());
        b
    }

    #[inline(always)]
    fn contains(self, user: &[u8; 20]) -> bool {
        let bounds = self.limits();
        // Declaring the range first affects the order of the zero stores.
        #[cfg(not(late_range))]
        let mut r;
        let start = Self::endpoint(self.prefix(), bounds.start);
        #[cfg(late_range)]
        let mut r;
        r = Range {
            start: [0; 20],
            end: self.key(bounds.end),
        };
        r.start.copy_from_slice(&start);
        r.contains(user)
    }
}
#[inline(never)]
pub fn within(kind: Family, user: &[u8; 20]) -> bool {
    kind.contains(user)
}
