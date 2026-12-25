// MIT. Pure compile-time probes of the recorded Rust standard-library types.
use std::backtrace::Backtrace;
use std::collections::{BTreeMap, btree_map, btree_set};
use std::hint::black_box;
use std::process::Command;
use std::ptr::drop_in_place;
use std::str::Split;
use std::sync::LazyLock;

#[global_allocator]
static ALLOCATOR: adapter::Jemalloc = adapter::Jemalloc;

fn force_lock(value: &'static LazyLock<[u64; 10]>) -> &'static [u64; 10] {
    LazyLock::force(value)
}
fn main() {
    black_box(drop_in_place::<Command> as *const ());
    black_box(drop_in_place::<Backtrace> as *const ());
    black_box(drop_in_place::<BTreeMap<([u64; 7],), [u64; 2]>> as *const ());
    black_box(<btree_map::Iter<[u64; 3], [u8; 0]> as Iterator>::next as *const ());
    black_box(<btree_set::Iter<u64> as Iterator>::next as *const ());
    black_box(<Split<char> as DoubleEndedIterator>::next_back as *const ());
    black_box(force_lock as *const ());
}
