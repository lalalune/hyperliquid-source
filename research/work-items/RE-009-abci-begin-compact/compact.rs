use rayon::iter::plumbing::UnindexedConsumer;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct User([u64; 11]);
pub enum Users<'a> {
    Short(rayon::collections::vec_deque::Iter<'a, (Address, User)>),
    Tree(rayon::collections::btree_map::Iter<'a, Address, User>),
}
impl<'a> ParallelIterator for Users<'a> {
    type Item = (&'a Address, &'a User);
    fn drive_unindexed<C: UnindexedConsumer<Self::Item>>(self, c: C) -> C::Result {
        match self {
            Users::Short(s) => s.map(|(a, x)| (a, x)).drive_unindexed(c),
            Users::Tree(t) => t.drive_unindexed(c),
        }
    }
}
#[unsafe(no_mangle)]
pub fn candidates(set: &mut BTreeSet<Address>, map: Users) {
    set.par_extend(map.filter_map(|(a, v)| {
        if v.0[7] == 0 && v.0[10] == 0 {
            Some(*a)
        } else {
            None
        }
    }));
}
