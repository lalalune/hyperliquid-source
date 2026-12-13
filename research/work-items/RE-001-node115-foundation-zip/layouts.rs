//! Structural layouts inferred from #115 length checks and nested cleanup tables.
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("../../../src/node115-base/src/zip_equal.rs");
enum Detail {
    A([u8; 40]),
    B,
    C,
    D,
    E(String),
}
enum Row {
    A(Vec<Detail>),
    B(Vec<Option<String>>),
    C([u8; 56]),
    D(Vec<u64>),
    E(Option<String>),
    F(Option<String>),
    G,
    H,
    I,
    J,
    K,
    L,
    M(Vec<String>),
    N,
    O,
}
type Outcome = Result<Row, String>;
type Left = ([u8; 32], u64);
type Right = Vec<Outcome>;
const _: () = assert!(size_of::<Detail>() == 48 && size_of::<Outcome>() == 64);
#[inline(never)]
pub fn retain() {
    black_box(zip_equal::<Left, Right> as fn(_, _) -> _);
    black_box(
        Vec::<(Left, Right)>::from_iter::<
            std::iter::Zip<std::vec::IntoIter<Left>, std::vec::IntoIter<Right>>,
        > as fn(_) -> _,
    );
    black_box(std::mem::drop::<Vec<Right>> as fn(_));
    black_box(std::mem::drop::<Right> as fn(_));
    black_box(std::mem::drop::<Outcome> as fn(_));
}
