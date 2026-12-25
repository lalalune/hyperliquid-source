include!("jem.rs");
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[repr(C)]
pub struct Value {
    time: u64,
    #[cfg(wrapped)]
    set: Owner,
    #[cfg(not(wrapped))]
    set: BTreeSet<u8>,
    words: [u64; 3],
    flag: bool,
}
#[repr(transparent)]
pub struct Owner(std::mem::ManuallyDrop<BTreeSet<u8>>);
// SAFETY: Owner is transparent, never moved out and only dropped here.
impl Drop for Owner {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}

type Key = [u8; 32];
#[unsafe(no_mangle)]
pub fn promote(rows: VecDeque<(Key, Value)>) -> BTreeMap<Key, Value> {
    rows.into_iter().collect()
}
#[cfg(split)]
#[unsafe(no_mangle)]
pub fn split(map: &mut BTreeMap<Key, Value>, key: &Key) -> BTreeMap<Key, Value> {
    map.split_off(key)
}

const _: () = {
    assert!(std::mem::size_of::<(Key, Value)>() == 96);
    assert!(std::mem::offset_of!(Value, set) == 8);
    assert!(std::mem::offset_of!(Value, flag) == 56);
};
