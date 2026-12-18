use rayon::prelude::*;
use std::collections::LinkedList;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct Detail([u64; 4], Vec<u8>, [u64; 11]);
#[repr(C)]
pub struct Data(Vec<Detail>, [u64; 11]);
#[repr(C)]
pub struct Row(Address, Data);
const _: () = assert!(size_of::<Row>() == 136 && size_of::<Detail>() == 144);
#[unsafe(no_mangle)]
pub fn project(v: Vec<Address>, ctx: &u64, f: fn(&u64, Address) -> Data) -> LinkedList<Vec<Row>> {
    Addresses(v)
        .map(move |a| Row(a, f(ctx, a)))
        .collect_vec_list()
}
use rayon::iter::plumbing::UnindexedConsumer;
struct Addresses(Vec<Address>);
impl ParallelIterator for Addresses {
    type Item = Address;
    #[inline(never)]
    fn drive_unindexed<C: UnindexedConsumer<Address>>(self, c: C) -> C::Result {
        self.0.into_par_iter().drive_unindexed(c)
    }
    fn opt_len(&self) -> Option<usize> {
        Some(self.0.len())
    }
}
#[unsafe(no_mangle)]
pub fn drain_keys(
    v: &mut Vec<Address>,
    start: usize,
    end: usize,
    f: fn(Address) -> Data,
) -> Vec<Row> {
    v.par_drain(start..end).map(|a| Row(a, f(a))).collect()
}
#[unsafe(no_mangle)]
pub fn release_keys(drain: rayon::vec::Drain<'_, Address>) {
    drop(drain)
}

#[unsafe(no_mangle)]
pub fn row_destructor() -> unsafe fn(*mut Row) {
    std::ptr::drop_in_place::<Row>
}
