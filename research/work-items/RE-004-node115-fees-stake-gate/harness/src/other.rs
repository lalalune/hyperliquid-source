//! Other users of the maps and folds; they decide what stays a function of its own. Not reconstructed functions.
#![allow(unused_imports)]
use crate::{
    gate::{Error, required},
    state::{Address, Compact, Extended, Ntl, PerpVenue, SubAccount, Wei},
};
use std::hint::black_box;

#[cfg(o0)]
pub fn drop_perp(venue: &mut PerpVenue, user: &Address) -> bool {
    venue.users.swap_remove(user).is_some()
}
#[cfg(o1)]
pub fn drop_sub(state: &mut Compact, user: &Address) -> Option<Vec<SubAccount>> {
    state.sub_accounts.swap_remove(user)
}
#[cfg(o2)]
pub fn owner(state: &Compact, user: &Address) -> Option<Address> {
    *state.owners.get(user)?
}
#[cfg(o3)]
pub fn owner_b(state: &Extended, user: &Address) -> bool {
    state.has_owner(*user)
}
#[cfg(o4)]
pub fn volume_a(state: &Compact, user: &Address) -> Ntl {
    state.volume_with_sub_accounts(*user)
}
#[cfg(o5)]
pub fn volume_b(state: &Extended, user: &Address) -> Ntl {
    state.volume_with_sub_accounts(*user)
}
#[cfg(o6)]
pub fn single_a(state: &Compact, user: &Address) -> Ntl {
    state.volumes(*user).1
}
#[cfg(o7)]
pub fn single_b(state: &Extended, user: &Address) -> Ntl {
    state.volumes(*user).1
}
#[cfg(o8)]
pub fn add_owner(state: &mut Compact, user: Address, owner: Address) {
    state.owners.0.insert(user, Some(owner));
}
#[cfg(o9)]
pub fn drop_owner(state: &mut Compact, user: &Address) -> bool {
    state.owners.0.remove(user).is_some()
}
#[cfg(o10)]
pub fn has_tree(rows: &std::collections::BTreeMap<Address, Option<Address>>, user: &Address) -> bool {
    rows.contains_key(user)
}
#[cfg(o11)]
pub fn drop_spot(state: &mut Compact, user: &Address) -> bool {
    state.spot.swap_remove(user).is_some()
}
#[cfg(o12)]
pub fn subs(state: &Compact, user: &Address) -> usize {
    state.sub_accounts.get(user).map_or(0, Vec::len)
}
#[cfg(o13)]
pub fn required_a(state: &Compact, user: &Address) -> Result<Vec<Wei>, Error> {
    required(state, *user, 4, false)
}
#[cfg(o14)]
pub fn volume_from(state: &Compact, start: Ntl, user: Address) -> Ntl {
    state.volume_from(start, user)
}
pub fn roots() {
    #[cfg(o14)]
    black_box(volume_from as *const ());
    #[cfg(o0)]
    black_box(drop_perp as *const ());
    #[cfg(o1)]
    black_box(drop_sub as *const ());
    #[cfg(o2)]
    black_box(owner as *const ());
    #[cfg(o3)]
    black_box(owner_b as *const ());
    #[cfg(o4)]
    black_box(volume_a as *const ());
    #[cfg(o5)]
    black_box(volume_b as *const ());
    #[cfg(o6)]
    black_box(single_a as *const ());
    #[cfg(o7)]
    black_box(single_b as *const ());
    #[cfg(o8)]
    black_box(add_owner as *const ());
    #[cfg(o9)]
    black_box(drop_owner as *const ());
    #[cfg(o10)]
    black_box(has_tree as *const ());
    #[cfg(o11)]
    black_box(drop_spot as *const ());
    #[cfg(o12)]
    black_box(subs as *const ());
    #[cfg(o13)]
    black_box(required_a as *const ());
}
