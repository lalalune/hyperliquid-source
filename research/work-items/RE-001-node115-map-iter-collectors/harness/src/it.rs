//! Vectors collected from iterators over a ring-or-tree map. One scenario per build (`--cfg row="..."`). Compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::hint::black_box as b;
use std::num::NonZeroU8;
type A20 = [u8; 20];

/// Ring or tree map: the layout of the node's `L1Map`. The ring is the first variant, which decides the block order.
pub enum L1<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
pub enum Own<K, V> { Ring(vec_deque::IntoIter<(K, V)>), Tree(btree_map::IntoIter<K, V>) }
pub enum Ref<'a, K, V> { Ring(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }

impl<K, V> Iterator for Own<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> { match self { Own::Tree(i) => i.next(), Own::Ring(i) => i.next() } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Own::Tree(i) => i.size_hint(), Own::Ring(i) => i.size_hint() } }
}
impl<'a, K, V> Iterator for Ref<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self { Ref::Tree(i) => i.next(), Ref::Ring(i) => i.next().map(|(k, v)| (k, v)) } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Ref::Tree(i) => i.size_hint(), Ref::Ring(i) => i.size_hint() } }
}
impl<K, V> IntoIterator for L1<K, V> {
    type Item = (K, V);
    type IntoIter = Own<K, V>;
    fn into_iter(self) -> Own<K, V> { match self { L1::Tree(t) => Own::Tree(t.into_iter()), L1::Ring(r) => Own::Ring(r.into_iter()) } }
}
impl<K, V> L1<K, V> {
    pub fn iter(&self) -> Ref<'_, K, V> { match self { L1::Tree(t) => Ref::Tree(t.iter()), L1::Ring(r) => Ref::Ring(r.iter()) } }
}

/// Two callers of one collector keep it out of line.
macro_rules! scene {
    ($name:literal, |$m:ident: $mt:ty $(, $x:ident: $xt:ty)?| -> $out:ty { $($e:tt)* }) => {
        #[cfg(row = $name)]
        mod scene {
            use super::*;
            #[inline(never)]
            pub fn first($m: $mt $(, $x: $xt)?) -> $out { $($e)* }
            #[inline(never)]
            pub fn second($m: $mt $(, $x: $xt)?) -> $out { b(1u8); $($e)* }
            pub fn keep() {
                b(first as *const ());
                b(second as *const ());
            }
        }
    };
}
/// A value of 32 bytes: an optional word, a word and a byte that is never zero.
pub struct Quote { pub mark: Option<u64>, pub size: u64, pub side: NonZeroU8 }
/// An address of its own type, as the output of a mapping closure.
pub struct Wrap(pub A20);
/// The body of a filter that is too large to be inlined.
macro_rules! big { ($u:ident, $d:ident, $v:ident, $r:expr) => {{
    b(($u, $d, $v)); b(($d, $v, 1)); b(($u, $v, 2)); b(($u, $d, 3)); b(($v, $d, 4)); b(($v, $u, 5)); b(($d, $u, 6)); b(($u, 7)); b(($d, 8)); b(($v, 9));
    if b(false) { return None }
    b(($u, $d, $v, 10)); b(($d, $v, 11)); b(($u, $v, 12)); b(($u, $d, 13)); b(($v, $d, 14)); b(($v, $u, 15)); b(($d, $u, 16)); b(($u, 17)); b(($d, 18)); b(($v, 19));
    if b(true) { return None }
    $r
}} }

// Owning iterator over (address, word) rows: as it is, and through a mapping closure.
scene!("own_a20_u64", |m: L1<A20, u64>| -> Vec<(A20, u64)> { m.into_iter().collect() });
scene!("own_a20_u64_wrap", |m: L1<A20, u64>| -> Vec<(Wrap, u64)> { m.into_iter().map(|(k, v)| (Wrap(k), v)).collect() });
// Owning iterator, three of the four fields of a 40-byte row.
scene!("own_quote", |m: L1<u64, Quote>| -> Vec<(u64, u64, NonZeroU8)> { m.into_iter().map(|(k, v)| (k, v.size, v.side)).collect() });
// Borrowing iterator, key and one byte of the value; key and a value of four bytes.
scene!("ref_quote_u8", |m: &L1<u64, ([u64; 3], u8)>| -> Vec<(u64, u8)> { m.iter().map(|(k, v)| (*k, v.1)).collect() });
scene!("ref_a20_b4", |m: &L1<A20, [u8; 4]>| -> Vec<(A20, [u8; 4])> { m.iter().map(|(k, v)| (*k, *v)).collect() });
// Tree alone: the pairs of references, and the keys of a set through a filter that stays out of line.
scene!("pair_a20_v56", |m: &BTreeMap<A20, [u64; 7]>| -> Vec<(&A20, &[u64; 7])> { m.iter().collect() });
scene!("fmset", |m: &BTreeSet<A20>, x: &u64| -> Vec<(A20, A20)> { m.iter().filter_map(move |k| big!(x, x, k, Some((*k, *k)))).collect() });

/// Other users of the vector code, so that the shared reserve helper keeps its size and alignment arguments.
mod other {
    use super::*;
    #[inline(never)]
    pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> { d.into_iter().collect() }
    #[inline(never)]
    pub fn other_words(d: &[u32]) -> Vec<u32> { d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect() }
    #[inline(never)]
    pub fn sized(n: usize) -> (Vec<u8>, Vec<u16>, Vec<u32>, Vec<u128>) {
        (Vec::with_capacity(n), Vec::with_capacity(n + 1), Vec::with_capacity(n + 2), Vec::with_capacity(n + 3))
    }
}

fn main() {
    scene::keep();
    b(other::other_tree as fn(_) -> _);
    b(other::other_words as fn(_) -> _);
    b(other::sized as fn(_) -> _);
}
