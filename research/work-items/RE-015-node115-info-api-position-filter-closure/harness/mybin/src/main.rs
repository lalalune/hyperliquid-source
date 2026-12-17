#![forbid(unsafe_code)]
use myerr::model::*;
use mylib::row::*;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(myerr::other::fill(black_box(&mut [1; 8])));
    black_box(myerr::other::last_one(black_box(None).unwrap()));
    black_box(myerr::other::last_two(black_box(None).unwrap()));
    let state: Box<State> = black_box(None).unwrap();
    let mut cache: SortedMap<usize, i64> = black_box(None).unwrap();
    let p: Position = black_box(None).unwrap();
    black_box(position_row::<1>(
        &p,
        black_box(1),
        black_box(Default::default()),
        &mut Source::Live(&state, &mut cache),
    ));
    black_box(position_row::<1>(
        &p,
        black_box(1),
        black_box(Default::default()),
        &mut Source::Dex(&state.dexes[0]),
    ));
    if let SortedMap::Large(t) = black_box(None::<SortedMap<u64, Tier>>).unwrap() {
        let mut r = t.range(black_box(1)..);
        while let Some(x) = r.next_back() {
            black_box(x);
        }
        black_box(r.next_back());
    }
    let mode: Mode = black_box(None).unwrap();
    let d: &Dex = black_box(None).unwrap();
    let u: Address = black_box(None).unwrap();
    black_box(rows::<2>(black_box(None).unwrap(), &mode, &mut cache, d, &u));
    black_box(mylib::row::drain::<1>(black_box(None).unwrap()));
}
