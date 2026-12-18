// Iterator layout probe. The filter and fallback are witnesses only.
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::collections::BTreeSet;

#[repr(C)]
pub struct Row {
    name: String,
    info: usize,
}

#[repr(C)]
pub struct Table {
    rows: Vec<Row>,
    other: [usize; 7],
    group: usize,
}

#[inline(never)]
pub fn names(table: &Table, active: &Table, source: &Table) -> BTreeSet<String> {
    (0..table.rows.len())
        .map(|n| table.group * 10000 + n)
        .filter(|n| active.rows.get(n % 10000).is_some_and(|row| row.info != 0))
        .map(|n| {
            if n / 10000 == source.group {
                source.rows.get(n % 10000).map_or_else(String::new, |row| row.name.clone())
            } else {
                String::new()
            }
        })
        .collect()
}

fn main() {
    #[cfg(shared_sort)]
    std::hint::black_box(sortlib::sort_strings as fn(&mut [String]));
    std::hint::black_box(names as fn(&_, &_, &_) -> _);
}
