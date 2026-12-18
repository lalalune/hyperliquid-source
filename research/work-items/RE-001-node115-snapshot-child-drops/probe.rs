#![allow(dead_code)]
use std::io::BufWriter;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

enum SnapshotRoot {
    Children(Vec<Child>),
    Leaf(Box<BufWriter<blake3::Hasher>>),
}

#[repr(transparent)]
struct Child(Option<SnapshotRoot>);

enum SnapshotRootParent {
    Children(Vec<Child>),
    Leaf(Box<BufWriter<blake3::Hasher>>),
}

fn main() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<SnapshotRoot> as *const ());
    black_box(drop_in_place::<Option<SnapshotRootParent>> as *const ());
    black_box(drop_in_place::<std::vec::IntoIter<Option<SnapshotRootParent>>> as *const ());
}
