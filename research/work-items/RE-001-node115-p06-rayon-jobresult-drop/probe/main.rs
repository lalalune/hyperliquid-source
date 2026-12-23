// MIT. Probe for RE-001-node115-p06-rayon-jobresult-drop; compiled by build.sh, never run.
// JR stands for rayon_core::job::JobResult (None, Ok(T), Panic(Box<dyn Any + Send>)). Its Ok value is a pair
// of three-state values with a byte buffer in two of the states; Option<Result<String, String>> is a
// layout-equivalent stand-in, the node type names are not known.
#![allow(non_camel_case_types, dead_code)]
extern crate dep;
use std::any::Any;
use std::hint::black_box;
pub fn keep<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
pub enum JR<T> {
    N,
    O(T),
    P(Box<dyn Any + Send>),
}
pub type Half = Option<Result<String, String>>;
// rayon CollectResult: drops the initialized prefix of its slice.
pub struct CR<T> {
    start: *mut T,
    total: usize,
    init: usize,
}
impl<T> Drop for CR<T> {
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.start, self.init)) }
    }
}
#[repr(C)]
pub struct It([u64; 2], std::collections::BTreeSet<[u8; 32]>);
// rayon_core::job::StackJob stand-in: 0x40 bytes of latch and closure with no drop glue, then the JobResult.
#[repr(C)]
pub struct SJ([u64; 8], JR<CR<It>>);
fn main() {
    keep::<JR<(Half, Half)>>();
    keep::<SJ>();
}
