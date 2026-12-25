//! Independent model of node #115 code: only the machine code is compared, names are descriptive. Compiled, never run.
#![allow(dead_code, unexpected_cfgs)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! fill10 { ($x:ident) => { std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); } }
macro_rules! fill100 { ($x:ident) => { fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); } }
macro_rules! fill1000 { ($x:ident) => { fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); } }

mod abstraction;
mod actions;
mod limits;
mod outcome;
mod locus;
mod state;
mod tables;

fn main() {
    let n: Vec<String> = std::env::args().collect();
    if n.len() > 1 { actions::run(); tables::all(); std::hint::black_box((actions::weight as fn(), abstraction::weight as fn(), state::weight as fn(), locus::weight as fn(), limits::weight as fn(), outcome::weight as fn())); }
}
