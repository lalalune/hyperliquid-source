//! Vault follower lockup expiry (`0x44acdc0`, lead `l1/src/vault/mod.rs`).
use crate::User;
use chrono::{NaiveDateTime, TimeDelta};
use hl_i3925_b1_base::duration_from_secs;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    time::Duration,
};

/// Two-form map: a sorted deque, or a B-tree.
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, value)| value),
            Self::Large(m) => m.get(key),
        }
    }
}

/// 48-byte follower record. Only the timestamp at +0x24 is read here.
#[repr(C)]
pub struct FollowerState {
    unread: [u64; 4],
    unread_tail: u32,
    lockup_start: NaiveDateTime,
}

/// Vault fields read here: followers at +0x50 and lockup seconds at +0x78.
#[repr(C)]
pub struct Vault {
    unread_head: [u64; 10],
    followers: Map<User, FollowerState>,
    unread: u64,
    lockup_secs: f64,
}

/// Add a duration, saturating at `NaiveDateTime::MAX`.
fn saturating_add(time: NaiveDateTime, duration: Duration) -> NaiveDateTime {
    let nanos = duration.as_nanos().min(i64::MAX as u128) as i64;
    time.checked_add_signed(TimeDelta::nanoseconds(nanos))
        .unwrap_or(NaiveDateTime::MAX)
}

impl Vault {
    /// `0x44acdc0..0x44ad02c`: the follower's start time plus the lockup, or
    /// the Unix epoch for a user who is not a follower.
    #[inline(never)]
    pub fn lockup_until(&self, user: &User) -> NaiveDateTime {
        match self.followers.get(user) {
            Some(follower) => {
                saturating_add(follower.lockup_start, duration_from_secs(self.lockup_secs))
            }
            None => NaiveDateTime::default(),
        }
    }
}

pub fn anchor() {
    black_box(Vault::lockup_until as fn(&Vault, &User) -> NaiveDateTime);
}
