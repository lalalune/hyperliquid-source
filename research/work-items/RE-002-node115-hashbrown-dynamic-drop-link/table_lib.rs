use std::any::{Any, TypeId};
use std::collections::{hash_map::DefaultHasher, HashMap};
use std::hash::BuildHasherDefault;
use std::hint::black_box;

type Table<K> = HashMap<K, Box<dyn Any>, BuildHasherDefault<DefaultHasher>>;

#[inline(never)]
fn release<K>() {
    black_box(std::ptr::drop_in_place::<Table<K>> as unsafe fn(*mut Table<K>));
}

pub fn tables() {
    release::<TypeId>();
}
