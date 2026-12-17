//! RE-010. Special-account test at 0x4200710 and the range check at
//! 0x4200d90. Address ordering compares the full 20 bytes.
use super::keys::{address, Known, User};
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
    fn prefix(self) -> u8 {
        match self {
            P20 => 0x20,
            P30 => 0x30,
            P31 => 0x31,
            P32 => 0x32,
            P40 => 0x40,
            P50 => 0x50,
        }
    }

    fn limits(self) -> Range<u64> {
        match self {
            P20 | P32 | P50 => 0..99_999,
            P30 | P31 => 0..1_000_000,
            P40 => 1..2_000,
        }
    }

    fn key(self, index: u64) -> User {
        let mut bytes = [0; 20];
        bytes[0] = self.prefix();
        bytes[12..].copy_from_slice(&index.to_be_bytes());
        User(bytes)
    }

    #[inline(always)]
    fn contains(self, user: &[u8; 20]) -> bool {
        let bounds = self.limits();
        let prefix = self.prefix();
        let mut start = [0; 20];
        let end = self.key(bounds.end);
        start[0] = prefix;
        start[12..].copy_from_slice(&bounds.start.to_be_bytes());
        (start..end.0).contains(user)
    }
}

#[inline(never)]
pub fn within(kind: Family, user: &[u8; 20]) -> bool {
    kind.contains(user)
}

/// The caller handles the all-zero address separately.
#[inline(never)]
pub fn is_special_address(user: &[u8; 20]) -> bool {
    if (0..30).any(|i| address(Known::at(i)).0 == *user) {
        return true;
    }
    P20.contains(user)
        || P30.contains(user)
        || P31.contains(user)
        || P32.contains(user)
        || P40.contains(user)
        || within(P50, user)
}
