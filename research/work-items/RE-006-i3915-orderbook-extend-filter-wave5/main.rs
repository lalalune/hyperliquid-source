#![forbid(unsafe_code)]

use std::collections::{btree_map, vec_deque};
use std::hint::black_box;

/// 104-byte book order record paired with a `u64` OID (stride `0x70 = 112 B`) in
/// node #115 `.text` FDEs `0x233c7d0` (411 B) and `0x5b6dab0` (411 B).
#[repr(C)]
pub struct Order104 {
    pub user: u64,
    pub rest: [u64; 12],
}

/// 88-byte order record paired with a `u64` OID (stride `0x60 = 96 B`, `user` at `+0x10`) in
/// node #115 `.text` FDEs `0x233c2d0` (412 B) and `0x5b6d750` (412 B).
#[repr(C)]
pub struct Order88 {
    pub pad: [u64; 2],
    pub user: u64,
    pub rest: [u64; 8],
}

/// Optional user filter (`0` = all users, `1` = specific user `u64` at `+8`).
#[repr(u32)]
pub enum UserFilter {
    All = 0,
    User(u64) = 1,
}

pub struct FilterCtx<'a> {
    pub filter: &'a UserFilter,
}

impl<'a> FilterCtx<'a> {
    #[inline]
    fn matches(&self, user: u64) -> bool {
        match *self.filter {
            UserFilter::All => true,
            UserFilter::User(target) => user == target,
        }
    }
}

/// Clean-room two-variant `SmallMap::iter` matching node #115's niche layout
/// (`BTree` = 0/1, `VecDeque` = 2).
pub enum SmallMapIter<'a, K, V> {
    BTree(btree_map::Iter<'a, K, V>),
    VecDeque(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> SmallMapIter<'a, K, V> {
    #[inline(never)]
    fn next_slow(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            SmallMapIter::BTree(it) => it.next(),
            SmallMapIter::VecDeque(_) => None,
        }
    }
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallMapIter::VecDeque(it) => it.next().map(|(k, v)| (k, v)),
            SmallMapIter::BTree(_) => self.next_slow(),
        }
    }
}

#[inline(never)]
pub fn extend_oids_104(dst: &mut Vec<u64>, it: SmallMapIter<'_, u64, Order104>, ctx: &FilterCtx<'_>) {
    dst.extend(it.filter(|(_, v)| ctx.matches(v.user)).map(|(&k, _)| k));
}

#[inline(never)]
pub fn extend_oids_88(dst: &mut Vec<u64>, it: SmallMapIter<'_, u64, Order88>, ctx: &FilterCtx<'_>) {
    dst.extend(it.filter(|(_, v)| ctx.matches(v.user)).map(|(&k, _)| k));
}

fn main() {
    black_box(extend_oids_104 as fn(&mut Vec<u64>, SmallMapIter<'_, u64, Order104>, &FilterCtx<'_>));
    black_box(extend_oids_88 as fn(&mut Vec<u64>, SmallMapIter<'_, u64, Order88>, &FilterCtx<'_>));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    #[test]
    fn order_strides_and_user_offsets_match_node115() {
        assert_eq!(size_of::<(u64, Order104)>(), 0x70);
        assert_eq!(offset_of!(Order104, user), 0x00);
        assert_eq!(size_of::<(u64, Order88)>(), 0x60);
        assert_eq!(offset_of!(Order88, user), 0x10);
    }

    #[test]
    fn extend_filters_vecdeque_and_btree_variants_correctly() {
        let mut vd = VecDeque::new();
        vd.push_back((10, Order104 { user: 1, rest: [0; 12] }));
        vd.push_back((20, Order104 { user: 2, rest: [0; 12] }));
        vd.push_back((30, Order104 { user: 1, rest: [0; 12] }));

        let f_user = UserFilter::User(1);
        let ctx_user = FilterCtx { filter: &f_user };
        let mut out = Vec::new();
        extend_oids_104(&mut out, SmallMapIter::VecDeque(vd.iter()), &ctx_user);
        assert_eq!(out, vec![10, 30]);

        let mut bt = BTreeMap::new();
        bt.insert(100, Order88 { pad: [0; 2], user: 5, rest: [0; 8] });
        bt.insert(200, Order88 { pad: [0; 2], user: 6, rest: [0; 8] });
        let f_all = UserFilter::All;
        let ctx_all = FilterCtx { filter: &f_all };
        let mut out2 = Vec::new();
        extend_oids_88(&mut out2, SmallMapIter::BTree(bt.iter()), &ctx_all);
        assert_eq!(out2, vec![100, 200]);
    }
}
