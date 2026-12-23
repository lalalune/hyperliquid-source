//! Spot volumes per user.
use crate::scaled_vlm::Vlm;
use base::{L1Map, User};
use chrono::NaiveDate;
use indexmap::IndexMap;
use std::sync::LazyLock;

#[repr(C)]
pub struct SpotUser {
    pub a: [u64; 4],
    pub vlms: L1Map<NaiveDate, Vlm>,
    pub b: [u64; 2],
}

impl Default for SpotUser {
    #[inline(never)]
    fn default() -> Self {
        SpotUser {
            a: Default::default(),
            vlms: L1Map::Small(Default::default()),
            b: Default::default(),
        }
    }
}

static NO_SPOT: LazyLock<SpotUser> = LazyLock::new(SpotUser::default);

#[repr(C)]
pub struct SpotHouse {
    pub users: IndexMap<User, SpotUser>,
}

impl SpotHouse {
    pub fn user(&self, user: User) -> &SpotUser {
        self.users.get(&user).unwrap_or(&NO_SPOT)
    }
}
