use chrono::NaiveDateTime as DT;
use indexmap::IndexMap;
use std::collections::BTreeSet;

pub type Pending = BTreeSet<(Address, DT)>;

#[inline(never)]
pub fn add_pending(p: &mut IndexMap<Address, Pending>, a: Address, v: Pending) -> Option<Pending> {
    p.insert(a, v)
}

#[inline(never)]
pub fn add_primary(p: &mut IndexMap<Address, MainAgent>, a: Address, v: MainAgent) -> Option<MainAgent> {
    p.insert(a, v)
}

#[inline(never)]
pub fn add_reverse(p: &mut IndexMap<Address, Address>, a: Address, v: Address) -> Option<Address> {
    p.insert(a, v)
}
