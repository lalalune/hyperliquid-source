
// A second receiver loop with an observable barrier and a distinct
// monomorphized closure type. The item, group and error layouts stay fixed.
#[inline(never)]
pub fn second(root: &mut Node, groups: [Group<'_>; 59]) -> Result<(), VisitError> {
    root.root_slots()?
        .par_iter_mut()
        .zip(groups.into_par_iter())
        .try_for_each(|(slot, group)| visit_group(slot, black_box(group)))
}

pub fn also() {
    black_box(second as fn(_, _) -> _);
}
