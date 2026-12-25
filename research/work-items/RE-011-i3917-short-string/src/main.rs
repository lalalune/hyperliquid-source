mod jem;
#[global_allocator]
static ALLOCATOR: jem::Jemalloc = jem::Jemalloc;

use std::hint::black_box;

fn main() {
    black_box(base::short_string::short_string as fn(&str) -> u128);
    black_box(base::short_string::pack_rec as fn(&[u8], usize) -> u128);
    black_box(base::neighbour_set::go as fn(usize) -> usize);
    black_box(base::neighbour_sort::go as fn(usize) -> usize);
}
