#![forbid(unsafe_code)]
//! Upstream library crate hosting `RawVec<[u8; 20]>::grow_one` and layout checks for Wave 7.

pub type User = [u8; 20];

/// 88-byte order summary with zero-checked map lengths at +0x38 and +0x50.
#[repr(C)]
pub struct Orders {
    pub r: [u64; 5],
    pub b: [u64; 3],
    pub u: [u64; 3],
}

/// 112-byte (`0x70`) row holding a 20-byte user key at +0x00 and `Orders` at +0x18.
#[repr(C)]
pub struct Row112 {
    pub user: User,
    pub _pad: [u8; 4],
    pub orders: Orders,
}

#[inline(never)]
pub fn push_addr(v: &mut Vec<User>, x: User) {
    v.push(x);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn row112_and_orders_layout_matches_node115() {
        assert_eq!(size_of::<Orders>(), 0x58);
        assert_eq!(align_of::<Orders>(), 8);
        assert_eq!(offset_of!(Orders, b) + 16, 0x38);
        assert_eq!(offset_of!(Orders, u) + 16, 0x50);

        assert_eq!(size_of::<Row112>(), 0x70);
        assert_eq!(align_of::<Row112>(), 8);
        assert_eq!(offset_of!(Row112, user), 0x00);
        assert_eq!(offset_of!(Row112, orders), 0x18);
    }

    #[test]
    fn push_addr_grows_vec() {
        let mut v = Vec::new();
        push_addr(&mut v, [0xabu8; 20]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0], [0xabu8; 20]);
    }
}
