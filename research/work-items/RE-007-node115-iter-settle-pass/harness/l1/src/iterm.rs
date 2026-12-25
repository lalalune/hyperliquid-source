#![forbid(unsafe_code)]
//! L1Map IterMut pass 0x4205de0.

use std::hint::black_box;

pub mod base {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub struct IterMut<'a, K, V> { inner: Inner<'a, K, V> }
    pub enum Inner<'a, K, V> {
        Small(std::collections::vec_deque::IterMut<'a, (K, V)>),
        Large(std::collections::btree_map::IterMut<'a, K, V>),
    }
    impl<'a, K, V> Iterator for IterMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);
        fn next(&mut self) -> Option<(&'a K, &'a mut V)> {
            match &mut self.inner {
                Inner::Small(i) => i.next().map(|(k, v)| (&*k, v)),
                Inner::Large(i) => i.next(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
            let inner = match self {
                L1Map::Small(d) => Inner::Small(d.iter_mut()),
                L1Map::Large(t) => Inner::Large(t.iter_mut()),
            };
            IterMut { inner }
        }
    }
}
use base::L1Map;

pub type User = [u8; 20];

#[repr(C)]
pub struct V {
    pub tag: u32,
    pub w08: u64,
    pub x: u64,
    pub w18: u64,
    pub y: u64,
    pub z: u64,
    pub w30: u64,
    pub w38: u64,
}

pub struct Other {
    pub words: [u64; 4],
}

pub struct Holder {
    pub map: L1Map<u64, V>,
    pub other: Other,
}

#[repr(C)]
pub struct Ctx<'a> {
    pub user: User,
    pub b: &'a u64,
}

#[inline(never)]
pub(crate) fn settle(k: u64, x: u64, flag: bool, other: &Other, a: &u64, ctx: Ctx<'_>) {
    black_box((k, x, flag, other, a, ctx.user, ctx.b));
}

#[inline(never)]
pub fn pass_4205de0(h: &mut Holder, user: &User, a: &u64, b: &u64) {
    for (&k, v) in h.map.iter_mut() {
        if v.tag == 0 {
            let x = v.x;
            if x != 0 {
                v.x = 0;
                v.y = 0;
                v.z = 0;
            }
            settle(k, x, false, &h.other, a, Ctx { user: *user, b });
        }
    }
}

#[inline(never)]
pub fn settle_all(h: &mut Holder, user: &User, a: &u64, b: &u64) {
    for (k, v) in h.map.iter_mut() {
        settle(*k, v.w38, true, &h.other, a, Ctx { user: *user, b });
    }
}

#[inline(never)]
pub fn other_pass(h: &mut Holder) -> u64 {
    let mut n = 0;
    for (k, v) in h.map.iter_mut() {
        n += *k + v.w38;
        v.w30 = n;
    }
    n
}

#[inline(never)]
pub fn anchor() {
    black_box(pass_4205de0 as fn(&mut Holder, &User, &u64, &u64));
    black_box(settle_all as fn(&mut Holder, &User, &u64, &u64));
    black_box(other_pass as fn(&mut Holder) -> u64);
}
