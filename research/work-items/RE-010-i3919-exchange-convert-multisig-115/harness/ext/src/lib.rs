#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_l1map::L1Map;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[repr(u16)]
pub enum L1Error {
    Pad([u64; 13]) = 0,
    MultiSigUserNotFound = 0x127,
    MultiSigSignerNotFound = 0x128,
    MultiSigInvalidSigner = 0x129,
    MultiSigSelfSigner = 0x12a,
    Last(String) = 0x1a1,
}

pub struct MultiSigSigners {
    pub authorized_users: BTreeSet<User>,
    pub threshold: u64,
}

pub struct MultiSigTracker(pub L1Map<User, (BTreeSet<User>, u64)>);

impl MultiSigTracker {
    #[inline(never)]
    pub fn remove_user(&mut self, mut user: User) -> Result<(), L1Error> {
        if black_box(false) {
            user.0[0] ^= 1;
            black_box(&mut user);
            return Err(L1Error::MultiSigUserNotFound);
        }
        black_box((self, user));
        Ok(())
    }

    #[inline(never)]
    pub fn register_user(
        &mut self,
        mut user: User,
        mut authorized_users: BTreeSet<User>,
        threshold: u64,
    ) -> Result<(), L1Error> {
        if black_box(false) {
            user.0[0] ^= 1;
            authorized_users.insert(user);
            black_box((&mut user, &mut authorized_users));
            return Err(L1Error::MultiSigUserNotFound);
        }
        black_box((self, user, authorized_users, threshold));
        Ok(())
    }
}
