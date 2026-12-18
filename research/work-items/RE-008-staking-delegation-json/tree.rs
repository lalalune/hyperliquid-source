
// Only the large-map arm calls out. The compiler may emit a jump stub here.
#[inline(never)]
fn tree_next<'a, K, V>(iter: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    iter.next()
}
