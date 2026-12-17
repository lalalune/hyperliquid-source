#![forbid(unsafe_code)]
use mylib::{model::*, save::drive};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn state() -> Box<State> {
    black_box(Box::new(State { a: [0; 19], spot: Box::new([]), b: [0; 228], first: Box::new([]), c: [0; 364], second: Box::new([]) }))
}
fn name() -> Option<String> { black_box(None) }
fn main() {
    drive::<First>(state(), name, black_box(None), black_box(String::new()));
    drive::<Second>(state(), name, black_box(None), black_box(String::new()));
    macro_rules! fillers { ($($i:literal)*) => { $(
        black_box(mylib::convert::filler::<$i>(black_box(&mut [1; 8])));
        black_box(mylib::file::filler::<$i>(black_box(&mut [1; 8])));
    )* } }
    fillers!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23);
    macro_rules! maps { ($($n:literal)*) => { $( {
        let mut m = std::collections::BTreeMap::<u8, [u8; $n]>::new();
        m.insert(black_box(1), [1; $n]);
        black_box(m.remove(&2));
        black_box(&m);
        for x in m { black_box(x); }
    } )* } }
    maps!(3 4 5 6 7 8 9 10);
}
