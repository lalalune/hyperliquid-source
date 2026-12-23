// SPDX-License-Identifier: MIT
// Substitute for Rows::next in RE-008-i3928-current-stakes-115/probe.rs.
// Preserve the separate BTreeMap traversal call observed in both loops.
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Address, &'a Stake);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Iter::Small(ring) => ring.next().map(|(key, stake)| (key, stake)),
            Iter::Large(tree) => advance(tree),
        }
    }
}

#[inline(never)]
fn advance<'a>(
    tree: &mut std::collections::btree_map::Iter<'a, Address, Stake>,
) -> Option<(&'a Address, &'a Stake)> {
    tree.next()
}
