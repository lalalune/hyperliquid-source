#![forbid(unsafe_code)]
use std::{fmt, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../../src/node115-abci/src/state/diagnostic.rs"]
mod diagnostic;
use diagnostic::{LimitedDisplay, Quoted};

#[derive(Debug)]
#[allow(dead_code)]
struct Duration(f64);

fn other(out: &mut dyn fmt::Write, list: &Vec<u64>, elapsed: &Duration) -> fmt::Result {
    write!(
        out,
        "{} {}",
        LimitedDisplay(Quoted(list)),
        LimitedDisplay(Quoted(elapsed))
    )
}

fn main() {
    black_box(
        diagnostic::write_link_warning
            as fn(&mut dyn fmt::Write, &str, &str, &str, &String, &String, u64) -> fmt::Result,
    );
    black_box(other as fn(&mut dyn fmt::Write, &Vec<u64>, &Duration) -> fmt::Result);
}
