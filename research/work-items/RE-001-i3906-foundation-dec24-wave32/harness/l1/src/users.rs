use crate::{clearinghouse::*, l1_map::L1Map, terms::*};
use indexmap::IndexMap;
use std::{hash::{Hash, Hasher}, hint::black_box};
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Id(pub [u8; 16]);
impl Hash for Id { #[inline] fn hash<H: Hasher>(&self, state: &mut H) { state.write(&self.0) } }
#[inline(never)]
fn index_map<K: Copy + Eq + Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.entry(*k).or_default());
    black_box(m.entry(*black_box(k)).or_default());
    black_box(m.insert(*k, V::default()));
}
#[inline(never)]
pub fn fill(w: &mut L1Map<u64, Waiting>, p: &mut L1Map<u64, Position>, q: &L1Map<u64, [u64; 3]>, k: u64, t: Waiting) -> bool {
    let a = p.get(&k).is_some() ^ p.get(&(k + 1)).is_some() ^ q.get(&k).is_some();
    a ^ w.insert(k, t).is_some()
}
#[inline(never)]
pub fn all(c: &mut Clearinghouse, u: &User) {
    index_map(&mut c.users, u);
    index_map(&mut IndexMap::<User, u64>::new(), u);
    index_map(&mut IndexMap::<Id, [u64; 8]>::new(), &Id([1; 16]));
}
