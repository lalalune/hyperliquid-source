#![forbid(unsafe_code)]
#![allow(dead_code)]
//! node 115 p05 probe (MIT): VecDeque clone and extend(iter().cloned()) for ([u8; 64], W8b) and (User, String),
//! with this library at codegen-units 2, so that the <Cloned<vec_deque::Iter<_>> as Iterator>::fold and try_fold
//! halves of VecDeque::write_iter_wrapping stay out of line. V72, L1Map and P2 are the layout stand-ins of RE-001-node115-alloc-l1map-set-clone-subtree
//! (V72, W8 and W8b: 72-byte values holding an L1Map and a Result-like enum).
use std::collections::VecDeque;
use std::hint::black_box as bb;

#[inline(never)]
pub fn dq_ext<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) {
    d.extend(s.iter().cloned())
}
#[inline(never)]
pub fn dq_cl<T: Clone>(s: &VecDeque<T>) -> VecDeque<T> {
    s.clone()
}
pub fn pin<T: Clone + 'static>() {
    bb(dq_cl::<T> as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(dq_ext::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
}
pub mod s48 {
    use std::cmp::Ordering;
    use std::collections::{BTreeMap, VecDeque};
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct User(pub [u8; 20]);
    #[derive(Clone)]
    pub enum Rep<K, V> { Small(VecDeque<(K, V)>), Big(BTreeMap<K, V>) }
    #[derive(Clone)]
    pub struct L1Map<K, V>(Rep<K, V>);
    #[derive(Clone)]
    pub struct P2 { a: L1Map<u64, u64>, b: L1Map<u64, [u64; 3]> }
    impl PartialEq for P2 { fn eq(&self, _: &Self) -> bool { true } }
    impl Eq for P2 {}
    impl PartialOrd for P2 { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
    impl Ord for P2 { fn cmp(&self, _: &Self) -> Ordering { Ordering::Equal } }
    #[derive(Clone)]
    pub struct V72 { o: Result<[u8; 32], ()>, a: L1Map<P2, [u64; 4]> }
    #[derive(Clone)]
    pub struct W8 { o: Result<[u64; 4], ()>, a: L1Map<[u64; 4], P2> }
    #[derive(Clone)]
    pub struct W8b { o: Result<[u64; 4], ()>, a: L1Map<[u32; 8], P2> }
}
use s48::*;
/// The tree form of the same L1Map<[u8; 64], W8b> (node 115 clone_subtree 0x5223ae0); its presence keeps the
/// element clone inlined into the try_fold, as in node 115.
#[inline(never)]
pub fn oc(m: &std::collections::BTreeMap<[u8; 64], W8b>) -> std::collections::BTreeMap<[u8; 64], W8b> {
    m.clone()
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<([u8; 64], W8b)>();
    pin::<(User, String)>();
    bb(oc as fn(&_) -> _);
}
