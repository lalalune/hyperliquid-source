use std::collections::{BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
mod map {
    include!("../RE-001-node115-residual-star-collect/rows.rs");
}
use map::Hybrid;
enum Iter<K, V> {
    Ring(std::collections::vec_deque::IntoIter<(K, V)>),
    Tree(std::collections::btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for Iter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next(),
            Self::Tree(t) => t.next(),
        }
    }
}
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
struct Wire {
    r: VecDeque<u64>,
    t: Hybrid<u64, Trigger>,
    u: Option<Orders>,
    b: BTreeSet<u64>,
}
const _: () = assert!(std::mem::size_of::<Wire>() == 120);
const _: () = assert!(std::mem::size_of::<User>() == 88);
const _: () = assert!(std::mem::size_of::<Iter<u64, Trigger>>() == 72);
#[inline(never)]
fn convert(w: Wire) -> User {
    let b = w.b;
    let r = w.r;
    let u = w.u.unwrap_or_else(|| {
        let it = match w.t {
            Hybrid::Ring(r) => Iter::Ring(r.into_iter()),
            Hybrid::Tree(t) => Iter::Tree(t.into_iter()),
        };
        it.map(|(k, v)| (k, Order::Trigger(v))).collect()
    });
    User { b, r, u }
}
fn exercise(w: Wire) {
    std::hint::black_box(convert(w));
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Hybrid<u64, Trigger>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<BTreeSet<u64>> as *const ());
    std::hint::black_box(exercise as fn(Wire));
}
