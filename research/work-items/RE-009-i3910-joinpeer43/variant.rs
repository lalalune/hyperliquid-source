
// A distinct result type with byte-sized error and an explicit map.
#[inline(never)]
pub fn another(root: &mut Node, groups: [Group<'_>; 59]) -> Result<(), u8> {
    root.root_slots().map_err(|_| 17u8)?
        .par_iter_mut()
        .zip(groups.into_par_iter())
        .try_for_each(|(slot, group)| visit_group(slot, group).map_err(|_| 19u8))
}

pub fn also() {
    black_box(another as fn(_, _) -> _);
}
