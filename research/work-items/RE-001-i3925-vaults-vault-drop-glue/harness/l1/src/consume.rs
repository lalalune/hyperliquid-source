//! Consumers of the vault maps: each B-tree is also drained by value here,
//! so `IntoIter::dying_next` has more than one user.
use hl_i3925_b2_base::{vault::FollowerState, User};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[inline(never)]
pub fn drain_followers(map: BTreeMap<User, FollowerState>) -> Vec<User> {
    map.into_iter().map(|(user, _)| user).collect()
}

#[inline(never)]
pub fn drain_children(set: BTreeSet<User>) -> Vec<User> {
    set.into_iter().collect()
}

pub fn anchor() {
    black_box(drain_followers as fn(BTreeMap<User, FollowerState>) -> Vec<User>);
    black_box(drain_children as fn(BTreeSet<User>) -> Vec<User>);
}
