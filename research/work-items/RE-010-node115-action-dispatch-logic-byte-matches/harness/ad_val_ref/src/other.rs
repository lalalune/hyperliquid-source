#![forbid(unsafe_code)]

use crate::{SipState, User};
use indexmap::IndexMap;
use std::hint::black_box;

#[inline(never)]
pub fn touch_other(m: &mut IndexMap<User, User, SipState>, u: User) {
    m.insert(u, u);
    black_box(m.contains_key(&u));
    black_box(m.swap_remove(&u));
}
