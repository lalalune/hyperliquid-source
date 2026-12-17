use std::collections::HashMap;
use rustc_hash::FxHasher;
use std::hash::BuildHasherDefault;
type M<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
#[no_mangle]
pub fn pair(a: &mut M<(&str, u32), [u64; 7]>, n: usize) {
    a.reserve(n)
}
#[no_mangle]
pub fn string(a: &mut M<String, [u64; 76]>, n: usize) {
    a.reserve(n)
}
