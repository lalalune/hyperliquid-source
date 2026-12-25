//! Further users of the shared generic code. A build device, not recovered code.
use super::*;

/// The collect of 0x2a8ccc0, reduced.
#[inline(never)]
pub fn due(rows: &Vec<(User, [u64; 9])>, now: &u64) -> IndexMap<User, ()> {
    rows.par_iter().map(|r| (r.0, ())).filter(|(u, _)| u.0[3] as u64 % 40 == *now).collect()
}
#[inline(never)]
pub fn pairs(state: &State) -> Vec<(User, u64)> { state.users.par_iter().map(|(k, v)| (*k, v.head[0])).collect() }
#[inline(never)]
pub fn refs(v: Vec<(&User, &Orders)>) -> Vec<User> { v.into_par_iter().filter_map(|(u, o)| (o.r[0] == 7).then_some(*u)).collect() }
#[inline(never)]
pub fn words(v: Vec<u64>) -> Vec<u64> { v.into_par_iter().filter(|x| *x % 7 == 3).collect() }
#[inline(never)]
pub fn sums(state: &State) -> u64 { state.users.par_iter().map(|(_, v)| v.head[1] / 3).sum() }
#[inline(never)]
pub fn each(state: &State) { state.users.par_iter().for_each(|(k, v)| { black_box((k, v)); }) }
#[inline(never)]
pub fn ll0(n: usize) {
    let mut l: LinkedList<Vec<[u8; 1]>> = LinkedList::new();
    for _ in 0..n { l.push_back(Vec::new()); }
    let mut m = LinkedList::new();
    m.push_front(vec![[0; 1]; n]);
    l.append(&mut m);
    black_box(l.len());
}
#[inline(never)]
pub fn ll1(n: usize) {
    let mut l: LinkedList<Vec<[u16; 2]>> = LinkedList::new();
    for _ in 0..n { l.push_back(Vec::new()); }
    let mut m = LinkedList::new();
    m.push_front(vec![[0; 2]; n]);
    l.append(&mut m);
    black_box(l.len());
}
