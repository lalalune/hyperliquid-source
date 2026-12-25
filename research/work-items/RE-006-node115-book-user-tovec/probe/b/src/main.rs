use book_ser::*;
use l1map_ser::{L1Map, V200};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn u(n: u64) -> User<Perp> { User { m: std::marker::PhantomData, b: (0..n).collect(), r: (0..n).collect(), u: L1Map::Small(Default::default()) } }
#[derive(serde::Serialize)] pub struct Perp;
fn main() {
    let n = std::env::args().count() as u64;
    let v: V200 = ([n; 16], [n; 9]);
    let a: L1Map<u64, V200> = if n > 1 { L1Map::Small(VecDeque::from(vec![(n, v)])) } else { L1Map::Large(BTreeMap::from([(n, v)])) };
    black_box(owned(&Row { a: n, u: u(n), v: a, w: (0..n).collect(), x: (0..n).collect() }));
    black_box(owned(&vec![(n, u(n))]));
    let us: L1Map<u64, User<Perp>> = L1Map::Small(VecDeque::from(vec![(n, u(n))]));
    black_box(tovec(&us));
    black_box(pretty(&Row { a: n, u: u(n), v: L1Map::Small(Default::default()), w: (0..n).collect(), x: (0..n).collect() }));
}
