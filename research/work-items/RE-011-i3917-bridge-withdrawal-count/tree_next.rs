// Codegen experiment: preserve Iterator::next semantics while outlining the
// B-tree arm, as observed at the three call sites inside #115 0x43523d0.
#[inline(never)]
fn tree_next<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}
