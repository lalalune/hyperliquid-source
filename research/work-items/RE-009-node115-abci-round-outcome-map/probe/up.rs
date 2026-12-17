#![crate_type = "lib"]
use std::collections::{BTreeMap, VecDeque};

unsafe extern "C" {
    fn release_item(p: *mut Item);
}

#[repr(C)]
pub struct Item([u64; 8]);
impl Drop for Item {
    #[inline]
    fn drop(&mut self) {
        unsafe { release_item(self) }
    }
}

#[repr(C)]
pub struct Bundle {
    pub head: [u8; 32],
    pub items: Vec<Item>,
}

#[inline(never)]
pub fn push(q: &mut VecDeque<(u64, Bundle)>, v: (u64, Bundle)) {
    q.push_back(v)
}
#[inline(never)]
pub fn build(v: VecDeque<(u64, Bundle)>) -> BTreeMap<u64, Bundle> {
    v.into_iter().collect()
}
