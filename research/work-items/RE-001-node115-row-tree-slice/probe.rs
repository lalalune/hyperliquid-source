use std::{collections::BTreeMap, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Row = (u64, BTreeMap<[u8; 20], u128>);
fn main() {
    black_box(drop_in_place::<[Row]> as *const ());
}
