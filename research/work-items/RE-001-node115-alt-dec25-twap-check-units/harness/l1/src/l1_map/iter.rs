//! Shared iterator over both layouts.
use std::collections::btree_map;

pub struct Iter<'a, K, V>(pub Rows<'a, K, V>);
pub enum Rows<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Rows::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Rows::Large(rows) => unsafe { tree_next(rows) },
        }
    }
}

/// The tree step. A function of its own, as in the node (0x2385b20, 0x2385d50, 0x238ffe0); build device.
#[target_feature(enable = "rdseed")]
fn tree_next<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { rows.next() }
