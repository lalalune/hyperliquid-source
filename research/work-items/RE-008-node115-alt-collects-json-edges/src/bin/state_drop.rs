#![allow(dead_code)]
#[path = "../alloc.rs"]
mod alloc;
use std::alloc::Layout;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;
use std::mem::forget;
use std::ptr::drop_in_place;
use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "C-unwind" {
    fn ext_first(p: *mut u8);
    fn ext_drop(p: *mut u8);
}

// Field of type T at byte offset O of the owner. Locals of this type drop in reverse declaration order.
struct At<T, const O: usize>(*mut u8, PhantomData<T>);
impl<T, const O: usize> Drop for At<T, O> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_in_place(self.0.add(O) as *mut T) }
    }
}
#[inline(always)]
pub fn at<T, const O: usize>(p: *mut u8) -> At<T, O> {
    At(p, PhantomData)
}


#[repr(C)]
pub struct Row(u64, String, u64);
pub struct Key(String, u64);
pub enum Queue { Ring(VecDeque<Row>), Tree(BTreeMap<Key, u64>) }
#[repr(C)]
pub struct Object { vtable: &'static unsafe extern "C-unwind" fn(*mut u8) }
pub struct Handle(Option<&'static Object>);
impl Drop for Handle { #[inline(always)] fn drop(&mut self) { if let Some(o) = self.0 { unsafe { (*o.vtable)(o as *const Object as *mut u8) } } } }
macro_rules! opaque { ($($t:ident $f:ident $tag:expr;)*) => {$(
    #[inline(never)] fn $f(p: *mut u8) { black_box($tag as usize); unsafe { ext_drop(p) } }
    pub struct $t(u64);
    impl Drop for $t { #[inline(always)] fn drop(&mut self) { $f(self as *mut Self as *mut u8) } }
)*} }
opaque! { Lock drop_5a39fb0 1; Writer drop_5a4d200 2; Optional drop_5a5b1e0 3; }
pub struct First(u64);
impl Drop for First { #[inline(always)] fn drop(&mut self) { unsafe { ext_first(self as *mut Self as *mut u8) } } }
/// Bytes at +0, the queue at +0x18 and the handle at +0x50, dropped in that order. Its cleanup ends in its own
/// panic_in_cleanup block, as in #115, so it has drop glue of its own.
#[repr(C)]
pub struct Input(Vec<u8>, Inner);
#[repr(C)] pub struct Inner(Queue, [u64; 3], Handle);
struct Weak(*mut u8);
impl Drop for Weak {
    #[inline(always)]
    fn drop(&mut self) { unsafe {
        if self.0 as usize != usize::MAX && (*(self.0.add(8) as *const AtomicUsize)).fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            std::alloc::dealloc(self.0, Layout::from_size_align_unchecked(0x730, 8))
        }
    } }
}
#[inline(never)]
#[no_mangle]
pub unsafe fn drop_5a8da20(this: &mut *mut u8) {
    let p = *this;
    let weak = Weak(p);
    let optional: At<Optional, 0x38> = at(p);
    let lock_b: At<Lock, 0x410> = at(p);
    let lock_a: At<Lock, 0x168> = at(p);
    let first: At<First, 0x140> = at(p);
    let name: At<String, 0x20> = at(p);
    drop_in_place(p.add(0x6c0) as *mut Input);
    drop(name);
    drop(first);
    drop(lock_a);
    drop(lock_b);
    forget(optional);
    if *(p.add(0x138) as *const u32) != 1_000_000_000 {
        let writer: At<Writer, 0x40> = at(p);
        drop(at::<HashMap<[u64; 2], [u64; 4]>, 0xf0>(p));
        drop(writer);
    }
    drop(weak);
}
#[inline(never)] unsafe fn other_tree(p: *mut std::collections::btree_map::IntoIter<Key, u64>) { drop_in_place(p) }
#[inline(never)] unsafe fn other_tree2(p: *mut BTreeMap<Key, u64>, q: *mut BTreeMap<Key, u64>) { drop_in_place(p); black_box(q); drop_in_place(q) }
fn main() { black_box((drop_5a8da20 as *const (), other_tree as *const (), other_tree2 as *const ())); }
