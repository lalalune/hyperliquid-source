use indexmap::IndexMap;
use std::hint::black_box;
fn main() {
    black_box(IndexMap::<u64, (String, [u64; 1])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 2])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 3])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 4])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 7])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 8])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 9])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 10])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 14])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 15])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 19])>::clone as *const ());
    black_box(IndexMap::<u64, (String, [u64; 27])>::clone as *const ());
}
