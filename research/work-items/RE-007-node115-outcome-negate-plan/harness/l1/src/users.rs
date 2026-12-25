//! Other users of the helpers, so that they stay separate functions as in the node.
use crate::{outcome::*, spot::*};
use indexmap::IndexMap;
use std::{collections::*, hint::black_box};
fn exercise<K: Copy + Eq + std::hash::Hash, V>(m: &mut IndexMap<K, V>, k: &K, v: fn() -> V) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, v()));
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}
pub fn a(o: &mut IndexMap<u64, Outcome>, q: &mut IndexMap<u64, Question>, s: &mut IndexMap<User, SpotUser>, vo: fn() -> Outcome, vq: fn() -> Question, vs: fn() -> SpotUser) {
    exercise(o, black_box(&4), vo); exercise(q, black_box(&4), vq); exercise(s, black_box(&[4; 20]), vs);
}
pub fn b(s: &SpotUser, t: u64) -> Option<&Balance> { s.balances.get(&t) }
pub fn c(s: &SpotUser, t: u64) -> bool { s.balances.get(&t).is_some() }
pub fn d(m: &VecDeque<(u64, Balance)>, t: u64) -> Result<usize, usize> { m.binary_search_by(|(k, _)| k.cmp(&t)) }
pub fn e(s: &BTreeSet<u64>) -> u64 { let mut n = 0; for x in s { n ^= black_box(*x); } n }
pub fn f(s: &BTreeSet<u64>) -> Vec<u64> { s.iter().copied().collect() }
pub fn g(d: &ext::Decimals, s: &String) -> [u64; 4] {
    let p = |t| ext::parse_amount(d, t, s);
    [p(1).is_ok() as u64, p(2).unwrap_or(3), p(4).ok().unwrap_or(6), match p(5) { Ok(v) => v, Err(e) => { black_box(&e); 9 } }]
}
pub fn h(s: &SpotUser, t: [u64; 3]) -> u64 { let mut n = 0; for t in t { n ^= black_box(s.balance(t).total.0); } n }
