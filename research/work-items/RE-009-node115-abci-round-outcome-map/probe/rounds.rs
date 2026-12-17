//! Containers of `(u64, Bundle)`. The outcome drop is out of line and cannot unwind.
include!("alloc.rs");
use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place as glue;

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
type Pair = (u64, Bundle);

#[inline(never)]
pub fn find(q: &VecDeque<Pair>, k: &u64) -> Result<usize, usize> {
    q.binary_search_by(|e| e.0.cmp(k)).map(|x| x ^ 5)
}
#[inline(never)]
pub fn insert(q: &mut VecDeque<Pair>, at: usize, v: Pair) {
    q.insert(at, v)
}
#[inline(never)]
pub fn promote(d: VecDeque<Pair>) -> BTreeMap<u64, Bundle> {
    d.into_iter().collect()
}

fn main() {
    use std::hint::black_box as b;
    b(glue::<std::vec::IntoIter<Pair>> as unsafe fn(_));
    b(glue::<BTreeMap<u64, Bundle>> as unsafe fn(_));
    b(glue::<VecDeque<Pair>> as unsafe fn(_));
    b(find as fn(_, _) -> _);
    b(insert as fn(_, _, _));
    b(promote as fn(_) -> _);
}
