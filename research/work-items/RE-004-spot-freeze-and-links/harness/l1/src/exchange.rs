//! The exchange fields that these functions read, at their #115 offsets.
use crate::User;
use crate::spot_clearinghouse::SpotClearinghouse;
use base::L1Map;
use std::cell::Cell;

#[repr(C)]
pub struct PerpDex(pub [u64; 162]);
#[repr(C)]
pub struct Book(pub [u64; 36]);

#[repr(C)]
pub struct Exchange<P> {
    pub a: [u64; 12],
    pub time: (u64, u32),
    pub a2: [u64; 2],
    pub spot: SpotClearinghouse,
    pub pad: P,
    pub perps: Vec<PerpDex>,
    pub c: [u64; 0x48],
    pub links: L1Map<User, Link>,
    pub c1: [u8; 0x162],
    pub kind: u8,
    pub d: [u8; 0x2f3d],
    pub books: Vec<Book>,
    pub e: [u64; 0xa9],
    pub more: [Cell<u64>; 16],
}

/// One row of the user map at 0xa18. Only the user at 0xa0 is known here.
#[repr(C)]
pub struct Link {
    pub a: [u64; 20],
    pub up: User,
}

impl<P> Exchange<P> {
    /// Follows the links from `user` and reports whether `target` is on the way.
    #[inline(never)]
    pub fn leads_to(&self, user: &User, target: &User) -> bool {
        let mut user = *user;
        while let Some(link) = self.links.get(&user) {
            #[cfg(feature = "other_kind")]
            if link.up != *target {
                return true;
            }
            #[cfg(not(feature = "other_kind"))]
            if link.up == *target {
                return true;
            }
            user = link.up;
        }
        false
    }
}
