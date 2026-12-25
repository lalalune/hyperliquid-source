//! Other users of the parts. They decide which drop code stays a call, as it does in the node.
use crate::types::*;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
};

type Deque<V> = VecDeque<(u64, V)>;
type Map<V> = BTreeMap<u64, V>;
pub fn caches(b: Cache<Hash, Hash>, f: Cache<u64, Hash>, j: View) {
    black_box((&b, &f, &j));
}
pub fn tables(c: Table<u64, RowC>, d: Table<u64, RowD>, e: Table<u64, RowE>, i: Table<u64, RowI>) {
    black_box((&c, &d, &e, &i));
}
pub fn parts(n: Tail, m: BTreeMap<[u64; 2], u64>, h: Sender) {
    black_box((&n, &m, &h));
}
pub fn maps(c: Map<RowC>, d: Map<RowD>, e: Map<RowE>, i: Map<RowI>) {
    black_box((&c, &d, &e, &i));
}
pub fn deques(c: Deque<RowC>, d: Deque<RowD>, e: Deque<RowE>, i: Deque<RowI>) {
    black_box((&c, &d, &e, &i));
}
fn eat<K, V>(m: BTreeMap<K, V>) -> u64 {
    let mut n = 0;
    for (k, v) in m {
        black_box((&k, &v));
        n += 1;
    }
    n
}
pub fn plain(a: BTreeMap<Hash, ()>, b: BTreeMap<Hash, Hash>, f: Map<Hash>, j: BTreeMap<[u64; 2], u64>) -> u64 {
    eat(a) + eat(b) + eat(f) + eat(j)
}
pub fn rows(c: Map<RowC>, d: Map<RowD>, e: Map<RowE>, i: Map<RowI>, s: Map<String>) -> u64 {
    eat(c) + eat(d) + eat(e) + eat(i) + eat(s)
}
