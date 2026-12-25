//! Perp volumes per user of one DEX.
use crate::scaled_vlm::Vlm;
use base::{L1Map, User};
use chrono::NaiveDate;
use indexmap::IndexMap;
use std::sync::LazyLock;

#[repr(C)]
pub struct PerpUser {
    pub a: [u64; 5],
    pub vlms: L1Map<NaiveDate, Vlm>,
    pub b: [u64; 6],
}

impl Default for PerpUser {
    #[inline(never)]
    fn default() -> Self {
        PerpUser {
            a: Default::default(),
            vlms: L1Map::Small(Default::default()),
            b: Default::default(),
        }
    }
}

static NO_PERP: LazyLock<PerpUser> = LazyLock::new(PerpUser::default);

#[repr(C)]
pub struct PerpDex {
    pub a: [u64; 10],
    pub collateral: u64,
    pub b: u64,
    pub users: IndexMap<User, PerpUser>,
    pub c: [u64; 141],
}

impl PerpDex {
    pub fn user(&self, user: User) -> &PerpUser {
        self.users.get(&user).unwrap_or(&NO_PERP)
    }
}
