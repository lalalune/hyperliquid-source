use std::collections::{BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
mod map {
    include!("../RE-001-node115-residual-star-collect/rows.rs");
}
use map::Hybrid;
enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
            Self::Tree(t) => t.next(),
        }
    }
}
#[derive(Clone)]
struct Trigger([Word; 22], Vec<u64>);
#[cfg(spot)]
type Word = i64;
#[cfg(not(spot))]
type Word = u64;
enum Order {
    Trigger(Trigger),
    Trail(Trigger, u64, u64),
}
type Orders = Hybrid<u64, Order>;
struct User {
    r: VecDeque<u64>,
    u: Orders,
    b: BTreeSet<u64>,
}
struct Out {
    r: VecDeque<u64>,
    t: Hybrid<u64, Trigger>,
    u: Orders,
    b: BTreeSet<u64>,
}
const _: () = assert!(std::mem::size_of::<Order>() == 216);
#[inline(never)]
fn convert(User { b, r, u }: User) -> Out {
    let it = match &u {
        Hybrid::Ring(r) => Iter::Ring(r.iter()),
        Hybrid::Tree(t) => Iter::Tree(t.iter()),
    };
    let t = it
        .filter_map(|(&k, v)| match v {
            Order::Trigger(o) => Some((k, o.clone())),
            _ => None,
        })
        .collect();
    Out { b, r, u, t }
}
fn exercise(s: User) {
    std::hint::black_box(convert(s));
}
fn main() {
    std::hint::black_box(exercise as fn(User));
}
