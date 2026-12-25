//! Parallel collect of the users without open orders into an ordered set: the rayon bridge helper, folder and list code behind it.
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod glue;
mod rows;
use rows::*;

fn main() {
    black_box(black_box(empty_users as fn(&[(User, Orders)]) -> BTreeSet<User>)(&black_box(Vec::new())));
    black_box(black_box(empty_users_2 as fn(&[(User, Orders)], &mut BTreeSet<User>))(&black_box(Vec::new()), &mut black_box(BTreeSet::new())));
    glue::keep();
}
