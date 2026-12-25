// RE-002, node #115. Static compiler comparison only. MIT.
pub mod root_dispatch;
pub mod snapshot_root;
use rayon::prelude::*;
use root_dispatch::{visit_group, RootInput, VisitError};
use snapshot_root::SnapshotRoot;
use std::io::Sink;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Child = Option<SnapshotRoot<Sink>>;
type Group<'a> = &'a [&'a dyn RootInput<Sink>];

fn dispatch<const N: usize>(
    children: &mut [Child; N],
    groups: [Group; N],
) -> Result<(), VisitError> {
    children
        .par_iter_mut()
        .zip(groups)
        .try_for_each(|(child, group)| visit_group(child, group))
}
type Key = [u8; 20];
fn compact(items: &std::collections::VecDeque<(Key, [u64; 11])>) -> Vec<Key> {
    items
        .par_iter()
        .map(|(k, v)| (k, v))
        .filter_map(|(k, v)| (v[7] | v[10] == 0).then(|| *k))
        .collect()
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Child> as unsafe fn(*mut Child));
    std::hint::black_box(dispatch::<16> as fn(_, _) -> _);
    std::hint::black_box(compact as fn(_) -> _);
}
