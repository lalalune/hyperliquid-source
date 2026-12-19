// Allocator from RE-008-node115-lifecycle-vec-from-btree-iter/candidate.rs (MIT).
#![allow(dead_code)]
// Callback carriers adapted from RE-002-node115-l1map-nested-drops/probe.rs.
include!("jem.rs");
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
// The target calls through slot +0x20. These carriers constrain only the
// layout and calling convention. The table and callbacks are never created.
#[repr(C)]
struct Table<T> {
    reserved: [u64; 4],
    release: fn(&mut T, u64, u64),
}
#[repr(C)]
pub struct Key {
    table: &'static Table<[u64; 2]>,
    a: u64,
    b: u64,
    tail: [u64; 2],
}
impl Drop for Key {
    #[inline]
    fn drop(&mut self) {
        (self.table.release)(&mut self.tail, self.a, self.b)
    }
}
#[repr(C)]
pub struct Payload {
    reserved: u64,
    table: &'static Table<u64>,
    a: u64,
    b: u64,
    tail: u64,
}
impl Drop for Payload {
    #[inline]
    fn drop(&mut self) {
        (self.table.release)(&mut self.tail, self.a, self.b)
    }
}
#[repr(u64)]
pub enum Four {
    #[cfg(not(control))]
    A(Payload),
    #[cfg(control)]
    A(Vec<String>, [u64; 2]),
    B([u64; 5]),
    C,
    D,
}
#[repr(u64)]
pub enum Tag {
    A,
    B,
}
#[repr(C)]
pub struct Two(pub Tag, pub [u64; 6], pub Map<[u64; 6], Nested>);
type Nested = (Map<u64, [u64; 11]>, Map<u64, [u64; 11]>);
macro_rules! collect {
    ($name:ident,$k:ty,$v:ty) => {
        #[unsafe(no_mangle)]
        pub fn $name(it: std::collections::btree_map::IntoIter<$k, $v>) -> Vec<($k, $v)> {
            it.collect()
        }
    };
}
#[cfg(not(control))]
collect!(four, Key, Four);
#[cfg(control)]
collect!(four, (Vec<u64>, [u64; 2]), Four);
collect!(two, u64, Two);
collect!(nested, [u64; 6], Nested);
#[unsafe(no_mangle)]
pub fn other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
#[unsafe(no_mangle)]
pub fn other2(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
const _: () = {
    assert!(size_of::<(Key, Four)>() == 88);
    assert!(size_of::<(u64, Two)>() == 96);
    assert!(size_of::<([u64; 6], Nested)>() == 112);
    assert!(std::mem::offset_of!(Two, 2) == 56);
    assert!(std::mem::offset_of!(Table<u64>, release) == 32);
    assert!(std::mem::offset_of!(Key, tail) == 24);
};
