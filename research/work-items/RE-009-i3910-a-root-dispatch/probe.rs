#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/root_dispatch.rs"]
pub mod root_dispatch;
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
pub mod snapshot_root;
use rayon::prelude::*;
use root_dispatch::{visit_group, RootInput, VisitError, ROOT_SLOTS};
use snapshot_root::SnapshotRoot;
use std::io::Sink;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Node = SnapshotRoot<Sink>;
type Inputs<'a> = [&'a [&'a dyn RootInput<Sink>]; ROOT_SLOTS];
#[inline(never)]
pub fn dispatch(root: &mut Node, groups: Inputs<'_>) -> Result<(), VisitError> {
    root.root_slots()?
        .par_iter_mut()
        .zip(groups.into_par_iter())
        .try_for_each(|(slot, group)| visit_group(slot, group))
}
fn main() {
    std::hint::black_box(dispatch as fn(&mut Node, Inputs<'_>) -> Result<(), VisitError>);
}
