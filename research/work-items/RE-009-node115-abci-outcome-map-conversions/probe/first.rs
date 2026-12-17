//! Map conversions of the first `apply_block` copy. The outcome drop is out of line and cannot unwind.
include!("alloc.rs");
#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::{BTreeMap, VecDeque};

#[repr(C)]
pub struct Item([u64; 8]);
unsafe extern "Rust" {
    fn opaque(p: *mut Item);
}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn release_item(p: *mut Item) {
    unsafe { opaque(p) }
}
impl Drop for Item {
    fn drop(&mut self) {
        release_item(self)
    }
}

#[repr(C)]
pub struct Bundle {
    head: [u8; 32],
    items: Vec<Item>,
}
const _: () = assert!(size_of::<(u64, Bundle)>() == 0x40);

#[inline(never)]
pub fn record(m: &mut L1Map<u64, Bundle>, k: u64, v: Bundle) {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(v);
    }
}
#[inline(never)]
pub fn promote(d: VecDeque<(u64, Bundle)>) -> BTreeMap<u64, Bundle> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn demote(d: BTreeMap<u64, Bundle>) -> VecDeque<(u64, Bundle)> {
    d.into_iter().collect()
}

// Two vectors of another element layout. #115 passes size and alignment to its shared reserve
// helper (0x231e050); without another user rustc specialises the helper and the conversions change.
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> {
    d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect()
}

fn main() {
    use std::hint::black_box as b;
    b(record as fn(_, _, _));
    b(promote as fn(_) -> _);
    b(demote as fn(_) -> _);
    b(other_tree as fn(_) -> _);
    b(other_words as fn(_) -> _);
}
