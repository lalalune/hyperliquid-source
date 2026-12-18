use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct User([u64; 11]);
pub enum Users {
    Short(VecDeque<(Address, User)>),
    Tree(BTreeMap<Address, User>),
}
#[unsafe(no_mangle)]
pub fn candidates(map: &Users, set: &mut BTreeSet<Address>) {
    let pred = |(a, v): (&Address, &User)| {
        if v.0[7] == 0 && v.0[10] == 0 {
            Some(*a)
        } else {
            None
        }
    };
    match map {
        Users::Short(v) => set.par_extend(v.par_iter().map(|(a, x)| (a, x)).filter_map(pred)),
        Users::Tree(v) => set.par_extend(v.par_iter().filter_map(pred)),
    }
}

#[cfg(export_pairs)]
#[unsafe(no_mangle)]
pub fn pairs(v: &BTreeMap<Address, User>) -> Vec<(&Address, &User)> {
    v.iter().collect()
}
