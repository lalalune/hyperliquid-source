use alloc::{collections::btree_map::IntoIter, vec::Vec};
#[no_mangle]
pub fn convert(iter: IntoIter<String, usize>) -> alloc::collections::BTreeMap<String, Handle> {
    iter.map(|(key, h)| (key, Handle(h))).collect()
}
#[no_mangle]
pub fn release(v: Vec<(String, Handle)>) {
    drop(v)
}
