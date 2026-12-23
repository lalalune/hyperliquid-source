//! Other users of the same maps. In #115 the map helpers have many callers and stay out of line; a lone caller
//! would swallow them. These functions are a build device and claim nothing about the node.
use crate::perp::PerpUser;
use crate::spot::SpotUser;
use base::User;
use indexmap::{IndexMap, IndexSet};

#[inline(never)]
pub fn spot(map: &mut IndexMap<User, SpotUser>, user: User) -> bool {
    map.insert(user, SpotUser::default());
    map.swap_remove(&user).is_some()
}

#[inline(never)]
pub fn perp(map: &mut IndexMap<User, PerpUser>, user: User) -> bool {
    map.insert(user, PerpUser::default());
    map.swap_remove(&user).is_some()
}

#[inline(never)]
pub fn users(set: &mut IndexSet<User>, user: User) -> bool {
    set.insert(user)
}
