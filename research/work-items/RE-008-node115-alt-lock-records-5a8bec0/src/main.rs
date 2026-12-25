//! Layout model of the #115 lock records dropped by 0x4e50550, 0x5a41320 and Arc::drop_slow 0x5a8bec0.
//! Offsets and drop order are observed; every type and field name here is ours. MIT.
#![allow(dead_code)]
use lru::LruCache;
use std::collections::HashMap;
use std::hint::black_box;
use std::marker::PhantomData;
use std::sync::Arc;

#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

extern "Rust" {
    fn ext_drop(p: *mut u8);
    fn registration_drop(p: *mut u8);
}
// Opaque payloads whose drop is an out-of-line call in #115.
macro_rules! opaque { ($($t:ident $f:ident $n:expr, $tag:expr;)*) => {$(
    #[inline(never)] fn $f(p: *mut u8) { black_box($tag as usize); unsafe { ext_drop(p) } }
    #[repr(C)] pub struct $t([u64; $n]);
    impl Drop for $t { #[inline(always)] fn drop(&mut self) { $f(self as *mut Self as *mut u8) } }
)*} }
opaque! {
    ObserverA drop_4e4d950 0x2a8 / 8, 1; ObserverB drop_5a39fb0 0x2a8 / 8, 2;
    WriterA drop_4e50d90 1, 3; WriterB drop_5a4d200 1, 4;
    Tree drop_5245460 3, 5; RecordC drop_5a416b0 0x6c0 / 8, 6;
}
pub struct Registration([u64; 5]);
impl Drop for Registration { #[inline(always)] fn drop(&mut self) { unsafe { registration_drop(self as *mut Self as *mut u8) } } }

// Field of type T at byte offset O of the owner; declaration order in a view is the drop order.
struct At<T, const O: usize>(*mut u8, PhantomData<T>);
impl<T, const O: usize> Drop for At<T, O> {
    #[inline(always)]
    fn drop(&mut self) { unsafe { std::ptr::drop_in_place(self.0.add(O) as *mut T) } }
}
#[inline(always)] fn field<T, const O: usize>(p: *mut u8) -> At<T, O> { At(p, PhantomData) }
// The record is dropped through its own address: its glue is out of line on the unwind paths.
struct Field<T>(*mut T);
impl<T> Drop for Field<T> { #[inline(always)] fn drop(&mut self) { unsafe { std::ptr::drop_in_place(self.0) } } }
macro_rules! at { ($p:expr) => { field($p) } }

// 0x108-byte optional record: None is 1_000_000_000 in the nanosecond field at +0x100.
type Table = HashMap<[u64; 3], [u64; 3]>;
#[repr(C)] pub struct Record<W>([u64; 0x108 / 8], PhantomData<W>);
impl<W> Drop for Record<W> {
    #[inline(always)]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        if unsafe { *(p.add(0x100) as *const u32) } == 1_000_000_000 { return }
        let _view: (At<Table, 0xb8>, At<W, 8>) = (at!(p), at!(p));
    }
}
pub enum Tail { Map(Tree), List(Vec<[u64; 5]>, u64) }

struct ViewA { _tail: At<Tail, 0x6d0>, _name: At<String, 0x20>, _r: At<Registration, 0x140>,
    _a: At<ObserverA, 0x168>, _b: At<ObserverA, 0x410>, _rec: Field<Record<WriterA>> }
struct ViewB { _tail: At<Vec<RowT>, 0x6b0>, _name: At<String, 0x10>, _r: At<Registration, 0x130>,
    _a: At<ObserverB, 0x158>, _b: At<ObserverB, 0x400>, _rec: Field<Record<WriterB>> }
pub struct RowT([u64; 15]);
impl Drop for RowT { #[inline(always)] fn drop(&mut self) { let p = self as *mut Self as *mut u8; unsafe { ext_drop(p); ext_drop(p); ext_drop(p); ext_drop(p); ext_drop(p); ext_drop(p); ext_drop(p); ext_drop(p) } } }

#[inline(never)] #[no_mangle]
pub unsafe fn drop_4e50550(p: *mut u8) {
    let _v = ViewA { _tail: at!(p), _name: at!(p), _r: at!(p), _a: at!(p), _b: at!(p), _rec: Field(p.add(0x38) as *mut _) };
}
#[inline(never)] #[no_mangle]
pub unsafe fn drop_5a41320(p: *mut u8) {
    let _v = ViewB { _tail: at!(p), _name: at!(p), _r: at!(p), _a: at!(p), _b: at!(p), _rec: Field(p.add(0x28) as *mut _) };
}
// Payload of the shared Arc allocation (0x1498 bytes with the two counts): three lock records in a row.
#[repr(C)] pub struct Shared { a: RecordA, b: RecordB, c: RecordC }
#[repr(C)] pub struct RecordA([u64; 0x6f8 / 8]);
#[repr(C)] pub struct RecordB([u64; 0x6d0 / 8]);
struct ViewC { _tail: At<LruCache<u64, [u64; 8]>, 0x6b0>, _name: At<String, 0x10>, _r: At<Registration, 0x130>,
    _a: At<ObserverB, 0x158>, _b: At<ObserverB, 0x400>, _rec: Field<Record<WriterB>> }
impl Drop for RecordA {
    #[inline(always)]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        let _v = ViewC { _tail: at!(p), _name: at!(p), _r: at!(p), _a: at!(p), _b: at!(p), _rec: Field(unsafe { p.add(0x28) } as *mut _) };
    }
}
impl Drop for RecordB { #[inline(always)] fn drop(&mut self) { unsafe { drop_5a41320(self as *mut Self as *mut u8) } } }

fn main() {
    black_box((drop_4e50550 as *const (), std::ptr::drop_in_place::<Arc<Shared>> as *const ()));
}
