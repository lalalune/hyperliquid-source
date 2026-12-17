// Independently authored MIT boundary for node #115 display-name map demotion.
use std::collections::btree_map::IntoIter;
#[unsafe(no_mangle)]
#[inline(never)]
pub fn collect_names(input: IntoIter<[u8; 20], String>) -> Vec<([u8; 20], String)> {
    input.collect()
}
