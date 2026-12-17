#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs"]
mod keys;
use dex_registry::{permissions::PermissionTable, Address};
use keys::Hip3DeployActionVariant as Selector;
use std::collections::{BTreeMap, BTreeSet};
type Users = BTreeSet<Address>;
type Table = PermissionTable<Selector>;
#[inline(never)]
fn subdep_contains(map: &Table, user: &Address, key: Selector) -> bool {
    map.contains(user, key)
}
fn main() {
    std::hint::black_box((
        subdep_contains as *const (),
        Table::users as *const (),
        BTreeMap::<Selector, Users>::get::<Selector> as *const (),
        BTreeMap::<Selector, Users>::contains_key::<Selector> as *const (),
        BTreeMap::<Selector, Users>::get_key_value::<Selector> as *const (),
    ));
}
