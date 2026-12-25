//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code, unexpected_cfgs)]
macro_rules! fill10 { ($x:ident) => { std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); std::hint::black_box($x); } }
macro_rules! fill100 { ($x:ident) => { fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); fill10!($x); } }
macro_rules! fill1000 { ($x:ident) => { fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); fill100!($x); } }
mod abstraction;
mod actions;
mod outcome;
mod state;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(lookup::discard as fn(_));
    std::hint::black_box((outcome::weight as fn(), abstraction::weight as fn()));
    actions::keep::<0>();
    actions::keep::<0xb70>();
}
