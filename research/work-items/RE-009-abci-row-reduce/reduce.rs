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
    v.into_par_iter()
        .map(move |a| Row(a, f(ctx, a)))
        .collect_vec_list()
}
#[unsafe(no_mangle)]
pub fn known_keys(v: &[Address], f: fn(Address) -> Data) -> Vec<Row> {
    v.par_iter().map(|&a| Row(a, f(a))).collect()
}
#[unsafe(no_mangle)]
pub fn indexed_keys(v: Vec<Address>, f: fn(usize, Address) -> Data) -> Vec<Row> {
    v.into_par_iter()
        .enumerate()
        .map(|(i, a)| Row(a, f(i, a)))
        .collect()
}
