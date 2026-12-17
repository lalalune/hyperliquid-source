// Independently authored; SPDX-License-Identifier: MIT
use std::rc::Rc;
use std::cell::UnsafeCell;
type Handle = Rc<UnsafeCell<[u64; 44]>>;
#[cfg(not(test))]
extern "Rust" {
    fn initialize() -> Handle;
    fn reorder(items: &mut [[u8; 20]], handle: &mut Handle);
}
#[cfg(test)]
unsafe fn initialize() -> Handle { Rc::new(UnsafeCell::new([0;44])) }
thread_local! { static LOCAL: Handle = unsafe { initialize() }; }
#[no_mangle]
pub fn candidate(mut items: Vec<[u8;20]>) -> Vec<[u8;20]> {
    {
        let slice = items.as_mut_slice();
        let mut handle = LOCAL.with(Clone::clone);
        unsafe { reorder(slice, &mut handle); }
    }
    items
}
#[cfg(test)]
unsafe fn reorder(items: &mut [[u8;20]], h: &mut Handle) {
    assert_eq!(Rc::strong_count(h), 2);
    if items.first().is_some_and(|x|x[0]==255) { panic!("fixture unwind"); }
    items.reverse();
}
#[cfg(test)]
mod tests {
 use super::*;
 #[test] fn empty_and_single() {assert_eq!(candidate(vec![]),Vec::<[u8;20]>::new());assert_eq!(candidate(vec![[7;20]]),vec![[7;20]]);}
 #[test] fn contents_and_allocation() { let mut v=Vec::with_capacity(9);v.extend([[1;20],[2;20],[3;20]]);let p=v.as_ptr();let c=v.capacity();let out=candidate(v);assert_eq!(out,vec![[3;20],[2;20],[1;20]]);assert_eq!(out.as_ptr(),p);assert_eq!(out.capacity(),c); }
 #[test] fn balanced_on_return() { for _ in 0..10 {candidate(vec![[8;20]]);LOCAL.with(|h|assert_eq!(Rc::strong_count(h),1));} }
 #[test] fn balanced_on_unwind() {assert!(std::panic::catch_unwind(||candidate(vec![[255;20]])).is_err());LOCAL.with(|h|assert_eq!(Rc::strong_count(h),1));}
 #[test] fn dimensions() { assert_eq!(std::mem::size_of::<[u8;20]>(),20);assert_eq!(std::mem::align_of::<[u8;20]>(),1);assert_eq!(std::mem::size_of::<Handle>(),8); }
}
