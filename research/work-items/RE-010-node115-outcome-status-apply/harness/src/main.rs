use outcome_status_apply::*;
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut s = S { pad: [0; 0x438], t: T { n: 0, m: BTreeMap::new() } };
    let a = A { p: P { a: 1, b: 2 }, v: V { w: [0; 22] }, key: 3 };
    let inner = Inner { s1: String::new(), s2: String::new(), x: 0, map: BTreeMap::new() };
    let opt = black_box(Some(B { inner, id: 4 }));
    black_box(&mut s).apply(black_box(&a), opt);
    black_box(&s);
}
