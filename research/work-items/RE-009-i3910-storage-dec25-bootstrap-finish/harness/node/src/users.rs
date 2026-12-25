//! Other users of the same drop code. Not compared.
use crate::gossip_config::Shared;
use base::{Pair, Home, Message, State, Stored, Tree};
use std::sync::Arc;

macro_rules! drops { ($($name:ident $t:ty)*) => { $(
    #[inline(never)]
    pub fn $name(a: $t, b: $t) { base::work(&a); drop(a); base::work(&b); }
)* } }
drops!(stored Box<Stored> state Box<State> tree Tree home Home message Message shared Arc<Shared> plain Shared pair Pair);

/// Other code of the modules that hold large drop code. Not compared.
pub fn others(v: &mut [u64; 8]) {
    macro_rules! each { ($($n:literal)*) => { $(base::state::other::<$n>(v); base::row::other::<$n>(v); base::pair::other::<$n>(v);)* } }
    each!(0 1 2 3 4 5 6 7 8 9);
}
pub fn lists<const N: usize>(v: &mut Vec<[u64; N]>, m: &mut std::collections::BTreeMap<u64, [u64; N]>) {
    v.insert(1, [2; N]);
    v.remove(3);
    v.truncate(5);
    v.retain(|r| r[0] != 1);
    v.dedup();
    v.extend_from_slice(&[[1; N]; 3]);
    m.insert(1, [2; N]);
    m.remove(&3);
    m.pop_first();
    m.retain(|_, r| r[0] != 1);
}
pub fn all_lists(p: *mut u8) {
    macro_rules! each { ($($n:literal)*) => { $(unsafe { let (v, m) = &mut *(p as *mut (Vec<[u64; $n]>, std::collections::BTreeMap<u64, [u64; $n]>)); lists::<$n>(v, m) })* } }
    each!(1 2 3 4 5 6);
}

/// Other shared values. They keep the shared pointer code in a unit of its own.
pub fn shares(p: *mut u8) {
    macro_rules! each { ($($n:literal)*) => { $(unsafe {
        let a = &mut *(p as *mut Arc<([String; $n], Vec<String>)>);
        drop(std::mem::replace(a, Arc::new((std::array::from_fn(|_| String::new()), Vec::new()))));
        Arc::make_mut(a).1.clear();
    })* } }
    each!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
}
