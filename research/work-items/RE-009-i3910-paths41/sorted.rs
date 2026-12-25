// MIT. Retain the split, predicate, String collection and both B-tree roots.
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
fn collect(lines: String) -> BTreeSet<String> {
    lines.split('\n').filter(|p| std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false))
        .map(str::to_owned).collect()
}

fn main() {
    black_box(collect as fn(String) -> BTreeSet<String>);
    black_box(<String as std::fmt::Display>::fmt as *const ());
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
