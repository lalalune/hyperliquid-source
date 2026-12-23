//! Other users of the same maps. In #115 the map helpers have many callers and stay out of line; a lone caller
//! would swallow them. These functions are a build device and claim nothing about the node.
use base::{L1Map, User};
use indexmap::IndexMap;
use l1::exchange::{StakeLink, SubAccount};

#[inline(never)]
pub fn subs(map: &mut IndexMap<User, Vec<SubAccount>>, user: User) -> bool {
    map.insert(user, vec![]);
    map.swap_remove(&user).is_some()
}

#[inline(never)]
pub fn links(map: &mut L1Map<User, StakeLink>, user: User) -> bool {
    match map {
        L1Map::Small(rows) => rows.is_empty(),
        L1Map::Large(tree) => tree.get_key_value(&user).is_some(),
    }
}
