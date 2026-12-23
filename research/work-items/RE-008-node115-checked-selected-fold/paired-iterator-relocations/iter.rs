use std::collections::btree_map::Iter;
#[no_mangle]
pub fn stake_next<'a>(i: &mut Iter<'a, [u8; 20], u64>) -> Option<(&'a [u8; 20], &'a u64)> {
    i.next()
}
#[no_mangle]
pub fn selected_next<'a>(i: &mut Iter<'a, [u8; 20], ()>) -> Option<(&'a [u8; 20], &'a ())> {
    i.next()
}
