#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let o = offsets();
    black_box(&KEEP_S5A50A10);
    if std::env::args().count() > 1 {
        println!("{:x?}", o);
    }
}

use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::mem::ManuallyDrop;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
use std::time::Duration;

type P = *mut u8;
type U<const N: usize> = [u64; N];
type Cap = ManuallyDrop<Vec<u8>>;
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;

macro_rules! leaf {
    ($n:ident, $f:ident, $p:ty) => {
        pub struct $n($p);
        impl Drop for $n {
            #[inline]
            fn drop(&mut self) {
                unsafe { $f(self as *mut _ as P) }
            }
        }
        #[inline(never)]
        unsafe fn $f(p: P) {
            up::sink(line!(), p)
        }
    };
}

pub struct PV5a57e10(std::ptr::NonNull<u8>);
impl Drop for PV5a57e10 {
    #[inline]
    fn drop(&mut self) {
        unsafe { n115_5a57e10(self.0.as_ptr()) }
    }
}
#[inline(never)]
unsafe fn n115_5a57e10(p: P) {
    up::sink(line!(), p)
}

pub struct NA5a8c0f0(std::ptr::NonNull<AtomicUsize>);
impl Drop for NA5a8c0f0 {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            if self.0.as_ref().fetch_sub(1, Ordering::Release) != 1 {
                return;
            }
            fence(Ordering::Acquire);
            up::n115_5a8c0f0(self as *mut _ as P)
        }
    }
}

#[repr(C)]
pub struct PA2(PV5a57e10, NA5a8c0f0);
#[repr(C)]
pub struct HP(T3, U<137>);
#[repr(u8)]
pub enum T3 {
    A,
    B,
    C,
}
leaf!(H5a4bb80, n115_5a4bb80, HP);
#[repr(C)]
pub struct At<const A: usize, T, const B: usize>([u64; A], T, [u64; B]);
#[repr(C, align(8))]
pub struct Q8(bool, [u32; 1]);
leaf!(X5, n115_5a4d200, (Cap, U<19>));
leaf!(Y3, n115_5a39fb0, (Q8, U<84>));
pub struct A97i<X> {
    m: At<0, M<[u64; 3], [u64; 3]>, 3>,
    w: At<1, UnsafeCell<X>, 0>,
    q: Q8,
    d: Duration,
}
pub struct Lk(Q8, U<4>);
impl Drop for Lk {
    #[inline]
    fn drop(&mut self) {
        up::n115_15516f0(self as *mut _ as P)
    }
}

/// 0xb70-byte node state; fields declared in the observed drop order.
pub struct T1 {
    pa: PA2,
    h: H5a4bb80,
}

pub struct Inner {
    t1: T1,
    b: String,
    f: Lk,
    y1: Y3,
    y2: Y3,
    o: Option<A97i<X5>>,
    c0: Option<u64>,
    c1: Q8,
    e1: (&'static u8, U<6>),
}

pub struct S5a50a10 {
    inner: Inner,
    pool: rayon_core::ThreadPool,
    e2: U<4>,
}

pub fn offsets() -> [usize; 13] {
    use std::mem::{offset_of, size_of};
    [offset_of!(S5a50a10, inner.t1.pa), offset_of!(S5a50a10, inner.t1.h), offset_of!(S5a50a10, inner.b), offset_of!(S5a50a10, inner.f),
     offset_of!(S5a50a10, inner.y1), offset_of!(S5a50a10, inner.y2), offset_of!(S5a50a10, inner.o), offset_of!(S5a50a10, pool),
     offset_of!(S5a50a10, inner.c0), offset_of!(S5a50a10, inner.c1), offset_of!(S5a50a10, inner.e1), offset_of!(S5a50a10, e2),
     size_of::<S5a50a10>()]
}

#[used]
#[no_mangle]
pub static KEEP_S5A50A10: unsafe fn(*mut S5a50a10) = std::ptr::drop_in_place::<S5a50a10>;
