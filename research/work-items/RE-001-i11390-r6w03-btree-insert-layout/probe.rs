// SPDX-License-Identifier: MIT
// Independent layout probes; these names do not identify application types.
use std::collections::BTreeMap;
#[derive(Eq, PartialEq, Ord, PartialOrd)]
#[repr(C)]
pub struct Key([Word; KEY_WORDS]);
#[repr(C)]
pub struct Value([Word; VALUE_WORDS]);
#[cfg(drop_probe)]
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(&mut self.0); }
}
#[no_mangle]
#[inline(never)]
pub fn insert_probe(map: &mut BTreeMap<Key, Value>, key: Key, value: Value) {
    map.entry(key).or_insert(value);
}
#[no_mangle]
#[inline(never)]
pub fn insert_second(map: &mut BTreeMap<Key, Value>, key: Key, value: Value) {
    map.insert(key, value);
}
#[no_mangle]
pub static LAYOUT: [usize; 4] = [std::mem::size_of::<Key>(), std::mem::size_of::<Value>(), std::mem::align_of::<Key>(), std::mem::align_of::<Value>()];
