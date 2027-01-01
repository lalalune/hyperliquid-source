//! Writes the maps and records of the library crate; see `lib.rs`.
use rmp_keyed_records::*;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Another map, inside a struct with a flattened part. Without it the list writer keeps its element closure as a
    // call (control `noother`).
    #[cfg(feature = "other")]
    write(&black_box(Flat::<RingMap<User, u32>> { a: Default::default(), b: Default::default(), inner: Inner { x: 1, y: 2 } }));
    // The compared map only in a plain struct: the pair writer for the buffered output then has one user, the list
    // writer, and is opened inside it.
    write(&black_box(Plain::<RingMap<HashKey, Rec16>> { a: Default::default(), b: Default::default() }));
}
