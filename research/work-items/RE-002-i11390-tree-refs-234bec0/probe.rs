//! Collect key and value references without cloning either input.
use std::collections::BTreeMap;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

type Key = [u8; 20];
type Val = [u64; 11];

const _: () = {
    assert!(std::mem::size_of::<std::collections::btree_map::Iter<'static, Key, Val>>() == 72);
    assert!(std::mem::size_of::<(&Key, &Val)>() == 16);
};

#[no_mangle]
pub fn rows(d: &BTreeMap<Key, Val>) -> Vec<(&Key, &Val)> {
    // SAFETY: this concrete standard library iterator visits each
    // entry once and has the exact remaining length.
    unsafe { collector::gather(d.iter()) }
}
