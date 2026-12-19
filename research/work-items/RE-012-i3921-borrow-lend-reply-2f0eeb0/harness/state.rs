// SPDX-License-Identifier: MIT
// Layout model of the node 115 borrowLendUserState reply builder 0x2f0eeb0. Types and names are stand-ins.
pub mod base {
    use std::collections::{BTreeMap, VecDeque};
    pub struct Iter<'a, K, V> { inner: IterInner<'a, K, V> }
    pub enum IterInner<'a, K, V> {
        Small(std::collections::vec_deque::Iter<'a, (K, V)>),
        Large(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<(&'a K, &'a V)> {
            match &mut self.inner {
                IterInner::Small(i) => i.next().map(|(k, v)| (k, v)),
                IterInner::Large(i) => i.next(),
            }
        }
    }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
            let mut vec: Vec<(K, V)> = iter.into_iter().collect();
            vec.sort_by(|(a, _), (b, _)| a.cmp(b));
            vec.dedup_by(|a, b| if a.0 == b.0 { std::mem::swap(a, b); true } else { false });
            if vec.len() > 64 { L1Map::Large(vec.into_iter().collect()) } else { let mut d = VecDeque::from(vec); d.shrink_to_fit(); L1Map::Small(d) }
        }
    }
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
        pub fn iter(&self) -> Iter<'_, K, V> {
            let inner = match self {
                L1Map::Small(d) => IterInner::Small(d.iter()),
                L1Map::Large(t) => IterInner::Large(t.iter()),
            };
            Iter { inner }
        }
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
#[repr(C)]
pub struct A { pad: [u64; 11], f58: u64 }
pub struct B { pad: [u64; 16] }
pub struct Ctx;
#[repr(C)]
pub struct Position { w: [u64; 4] }
#[repr(C)]
pub struct Row { w: [u64; 6] }
#[repr(C)]
pub struct Summary { x: u64, z: u64, y: u64, t1: u64, t2: u64 }
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Health { A0, A1, A2, A3, A4 }
pub struct Reply {
    health: Health,
    health_factor: Option<f64>,
    token_to_state: L1Map<u64, Row>,
}
extern "Rust" {
    fn positions(a: &A) -> &L1Map<u64, Position>;
    fn project(k: &u64, v: &Position, b: &B, a: &A) -> Row;
}
#[no_mangle]
pub fn borrow_lend_reply(_ctx: &Ctx, a: &A, b: &B) -> Reply {
    let m = unsafe { positions(a) };
    let (health, health_factor) = match margin::summary(m, &a.f58, b) {
        Sum::Fail => (Health::A4, None),
        Sum::Ok(s) | Sum::Other(s) => {
            let h = if s.x > s.t2 { Health::A0 } else if s.x > s.t1 { Health::A1 } else if s.x > s.y { Health::A2 } else { Health::A3 };
            (h, if s.x == 0 { None } else { Some(s.y as f64 / s.x as f64) })
        }
    };
    let token_to_state = m.iter().map(|(k, v)| (*k, unsafe { project(k, v, b, a) })).collect();
    Reply { health_factor, token_to_state, health }
}
#[no_mangle]
pub fn call(c: &Ctx, a: &A, b: &B) -> u8 { borrow_lend_reply(c, a, b).health as u8 }
const _: () = assert!(std::mem::size_of::<Sum>() == 0x30);

mod margin {
    use super::*;
    extern "Rust" { fn summary_impl(m: &L1Map<u64, Position>, f: &u64, b: &B) -> Sum; }
    #[inline(never)]
    pub fn summary(m: &L1Map<u64, Position>, f: &u64, b: &B) -> Sum {
        unsafe { summary_impl(m, f, b) }
    }
}

#[repr(u8)]
pub enum Sum { Ok(Summary), Fail, Other(Summary) }
