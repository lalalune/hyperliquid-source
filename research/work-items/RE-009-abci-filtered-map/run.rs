use base::{ReplayMap, Row};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Input<'a> {
    entries: &'a [[u64; 19]],
    project: fn(&mut Input) -> Vec<Row>,
}
#[inline(never)]
fn project(mut input: Input) -> Vec<Row> {
    (input.project)(&mut input)
}
#[inline(never)]
fn materialize(input: &Input) -> ReplayMap {
    ReplayMap::from_rows(project(*input))
}
#[unsafe(no_mangle)]
pub fn collect(input: Input) -> ReplayMap {
    materialize(&input)
}
#[unsafe(no_mangle)]
pub fn constructor() -> for<'a, 'b> fn(&'a Input<'b>) -> ReplayMap {
    materialize
}
