#![forbid(unsafe_code)]
//! Bulk changes to a token's user set.

use std::hint::black_box;

use crate::meta::{SpotMeta, User};

/// Target `0x3c4ac20` (516 B).
#[inline(never)]
pub fn change_users_3c4ac20(meta: &mut SpotMeta, token: usize, add: &Vec<User>, remove: &Vec<User>) {
    let token = meta.token_mut(token);
    for user in add {
        token.users.insert(*user);
    }
    for user in remove {
        token.users.remove(user);
    }
}

#[inline(never)]
pub fn set_aux(users: &mut std::collections::BTreeSet<User>, user: &User) -> bool {
    users.insert(*user) ^ users.remove(user)
}

#[inline(never)]
pub fn anchor() {
    black_box(set_aux as fn(&mut std::collections::BTreeSet<User>, &User) -> bool);
    black_box(change_users_3c4ac20 as fn(&mut SpotMeta, usize, &Vec<User>, &Vec<User>));
}
