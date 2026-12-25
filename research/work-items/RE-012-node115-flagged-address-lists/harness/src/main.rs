//! Clean-room model for the RE-012 dec24 wave 14 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and function names are ours.
#![allow(dead_code)]
use std::hint::black_box;

mod jem_shim;
mod l1_map;
mod lists;
mod users;
#[cfg(f1)]
mod weight;
mod entry;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

#[cfg(f0)]
#[inline(never)]
fn fill<const N: usize>() { macro_rules! t { ($($a:tt)*) => {$(let _ = $a; black_box(N);)*} } macro_rules! u { ($($a:tt)*) => {$(let _ = $a; t!(0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);)*} } u!(0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0); }

fn main() {
    lists::keep();
    black_box((
        entry::node_main as *const (),
        users::user_a as *const (),
        users::user_b as *const (),
        lists::active as *const (),
        lists::ips as *const (),
    ));
}
