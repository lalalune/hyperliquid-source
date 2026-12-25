//! Further users of the generic callees; a build device only.
use super::*;
macro_rules! k { ($f:expr, $($a:expr),*) => { black_box(black_box($f)($($a),*)); } }
#[inline(never)] fn all<K: Clone + Ord, V>(m: &L1Map<K, V>) -> BTreeSet<K> { m.keys().cloned().collect() }
#[inline(never)] fn d<T>(t: T) { black_box(1); drop(t) }
#[inline(never)] fn to_vec(a: Users) -> Vec<Address> { a.into_iter().collect() }
#[inline(never)] fn push(a: Users, out: &mut Vec<Address>) { for u in a { if u[0] != 0 { out.push(u) } } }
#[inline(never)] fn walk<K: Ord, V>(m: &L1Map<K, V>) -> usize { let mut n = 0; for (k, v) in m.iter() { black_box((k, v)); n += 1 } n }
#[inline(never)] fn walk_mut<K: Ord, V>(m: &mut L1Map<K, V>) -> usize { let mut n = 0; for (k, v) in m.iter_mut() { black_box((k, v)); n += 1 } n }
#[inline(never)] fn copy<T: Clone>(t: &T) -> T { t.clone() }
use std::collections::BTreeMap;
#[inline(never)] fn drain<K, V>(m: BTreeMap<K, V>) -> usize { let mut n = 0; for x in m { black_box(&x); n += 1 } n }
#[inline(never)] fn get_hv<'a>(m: &'a L1Map<Hash, Voters>, k: &Hash) -> Option<&'a Voters> { m.get(k) }
pub fn keep() {
    k!(get_hv, &black_box(L1Map::new()), &[0; 32]);
    k!(discard, Quorum { signers: L1Map::new(), users: L1Map::new(), claim: [0; 32] });
    k!(drain::<Hash, Signature>, BTreeMap::new());
    k!(drain::<Hash, Voters>, BTreeMap::new());
    k!(drain::<Address, Signature>, BTreeMap::new());
    k!(push_u64, &mut vec![], 1);
    k!(push_row, &mut vec![], (1, Quorum { signers: L1Map::new(), users: L1Map::new(), claim: [0; 32] }));
    k!(all::<Hash, Signature>, &black_box(L1Map::new()));
    k!(all::<Address, Signature>, &black_box(L1Map::new()));
    k!(d::<BTreeSet<Hash>>, BTreeSet::new());
    k!(d::<Voters>, Voters { signers: L1Map::new(), users: L1Map::new() });
    k!(to_vec, Users::new());
    k!(push, Users::new(), &mut vec![]);
    k!(walk::<Hash, Voters>, &black_box(L1Map::new()));
    k!(walk_mut::<u64, Votes>, &mut black_box(L1Map::new()));
    k!(copy::<Voters>, &black_box(Voters { signers: L1Map::new(), users: L1Map::new() }));
    k!(copy::<L1Map<Hash, Signature>>, &black_box(L1Map::new()));
    k!(copy::<L1Map<Address, Signature>>, &black_box(L1Map::new()));
}

#[inline(never)]
pub fn pad_pu(x: &mut [u64; 4], k: u64) {
    filler!(x, k, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38);
}
