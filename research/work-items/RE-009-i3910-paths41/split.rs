// MIT. Retain shared splitting, deletion and append of ordered String sets.
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
fn sorted(lines: String) -> BTreeSet<String> {
    lines.split('\n').filter(|p| std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false))
        .map(str::to_owned).collect()
}

fn main() {
    black_box(sorted as fn(String) -> BTreeSet<String>);
    black_box(BTreeSet::<String>::append as fn(&mut BTreeSet<String>, &mut BTreeSet<String>));
    black_box(BTreeSet::<String>::split_off::<String> as fn(&mut BTreeSet<String>, &String) -> _);
    black_box(BTreeSet::<String>::insert as fn(&mut BTreeSet<String>, String) -> _);
    black_box(BTreeSet::<String>::remove::<String> as fn(&mut BTreeSet<String>, &String) -> _);
    black_box(std::ptr::drop_in_place::<std::vec::IntoIter<String>> as *const ());
    black_box(std::ptr::drop_in_place::<std::vec::IntoIter<std::path::PathBuf>> as *const ());
    black_box(std::ptr::drop_in_place::<std::vec::IntoIter<Vec<u8>>> as *const ());
}
