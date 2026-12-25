//! Compile-only harness (MIT, never run): `DebugSet::entries` over a B-tree set of socket addresses.
//! Derived from the harness of RE-001-i11390-p03-ipv4-set-debug-entries with another element type.
//! The modules `sized` and `lists` and the trait `Fill` only set the sizes of codegen units (see README).
use std::collections::BTreeSet;
use std::hint::black_box;
use std::net::Ipv4Addr;

pub type Key = std::net::SocketAddr;

#[inline(always)]
pub fn key() -> Key {
    Key::from(([127, 0, 0, 1], 80))
}

pub struct Peers {
    pub peers: BTreeSet<Key>,
}

impl std::fmt::Debug for Peers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peers").field("peers", &&self.peers).finish()
    }
}

mod other {
    use super::*;

    #[inline(never)]
    pub fn users(s: &BTreeSet<Key>) -> u64 {
        let mut n = 0u64;
        for a in s.iter() {
            n += a.port() as u64;
        }
        n
    }
}

pub mod sized {
    use super::*;

    #[inline(never)]
    pub fn first(s: &BTreeSet<Key>) -> Option<Key> {
        s.first().copied()
    }
    #[inline(never)]
    pub fn last(s: &BTreeSet<Key>) -> Option<Key> {
        s.last().copied()
    }
    #[inline(never)]
    pub fn known(s: &BTreeSet<Key>) -> Option<Key> {
        s.contains(&key()).then_some(key())
    }
    #[inline(never)]
    pub fn from(s: &BTreeSet<Key>) -> Option<Key> {
        s.range::<Key, _>(key()..).next().copied()
    }
    pub fn keep() {
        black_box(first as fn(&_) -> _);
        black_box(last as fn(&_) -> _);
        black_box(known as fn(&_) -> _);
        black_box(from as fn(&_) -> _);
    }
}

pub mod lists {
    use std::hint::black_box;

    #[derive(Debug)]
    pub struct T0(pub u8);
    #[derive(Debug)]
    pub struct T1(pub u16);
    #[derive(Debug)]
    pub struct T2(pub u32);
    #[derive(Debug)]
    pub struct T3(pub u64);
    #[derive(Debug)]
    pub struct T4(pub u8);
    #[derive(Debug)]
    pub struct T5(pub u16);
    #[derive(Debug)]
    pub struct T6(pub u32);
    #[derive(Debug)]
    pub struct T7(pub u64);

    pub struct L<T>(pub Vec<T>);
    impl<T: std::fmt::Debug> std::fmt::Debug for L<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_list().entries(self.0.iter()).finish()
        }
    }
    pub fn keep() {
        black_box(<L<T0> as std::fmt::Debug>::fmt as fn(&L<T0>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T1> as std::fmt::Debug>::fmt as fn(&L<T1>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T2> as std::fmt::Debug>::fmt as fn(&L<T2>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T3> as std::fmt::Debug>::fmt as fn(&L<T3>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T4> as std::fmt::Debug>::fmt as fn(&L<T4>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T5> as std::fmt::Debug>::fmt as fn(&L<T5>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T6> as std::fmt::Debug>::fmt as fn(&L<T6>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
        black_box(<L<T7> as std::fmt::Debug>::fmt as fn(&L<T7>, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
    }
}

pub trait Fill {
    fn fill(&self, s: &BTreeSet<Key>) -> u64;
}
impl Fill for Ipv4Addr {
    #[inline(never)]
    fn fill(&self, s: &BTreeSet<Key>) -> u64 {
        let mut x = u32::from(*self) as u64;
        x ^= s.len() as u64;
        x = x.wrapping_mul(5) ^ black_box(0);
        x = x.wrapping_mul(6) ^ black_box(1);
        x = x.wrapping_mul(7) ^ black_box(2);
        x = x.wrapping_mul(8) ^ black_box(3);
        x = x.wrapping_mul(9) ^ black_box(4);
        x
    }
}

fn main() {
    black_box(<Ipv4Addr as Fill>::fill as fn(&_, &_) -> u64);
    lists::keep();
    sized::keep();
    let shown: fn(&Peers, &mut std::fmt::Formatter<'_>) -> std::fmt::Result = <Peers as std::fmt::Debug>::fmt;
    black_box(shown);
    black_box(other::users as fn(&_) -> _);
}
