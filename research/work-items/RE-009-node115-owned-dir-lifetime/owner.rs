#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use dir_lifetime::{build_mode, singleton};
use std::hint::black_box;

#[path = "../../../src/node115-db/src/owned_db_home/directory.rs"]
mod directory;

fn main() {
    dir_lifetime::check_membership();
    let name = black_box(String::from("fixture"));
    let owner = directory::OwnedDbDir::new(name.clone());
    assert_eq!(owner.path(), name);
    let other = owner.clone();
    drop(owner);
    assert_eq!(other.path(), name);
    drop(other);
    drop(directory::OwnedDbDir::new(name));
}
