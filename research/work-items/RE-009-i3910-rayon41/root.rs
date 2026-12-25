use super::*;
use crate::root_dispatch::{visit_group, RootInput, VisitError};
use crate::snapshot_root::SnapshotRoot;
use std::io::Sink;

type Node = SnapshotRoot<Sink>;
type Group<'a> = &'a [&'a dyn RootInput<Sink>];

#[inline(never)]
pub fn launch(root: &mut Node, groups: [Group<'_>; 59]) -> Result<(), VisitError> {
    root.root_slots()?
        .par_iter_mut()
        .zip(groups.into_par_iter())
        .try_for_each(|(slot, group)| visit_group(slot, group))
}

pub fn keep() {
    black_box(launch as fn(_, _) -> _);
}
