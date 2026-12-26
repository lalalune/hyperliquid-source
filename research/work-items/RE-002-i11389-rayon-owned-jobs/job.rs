// SPDX-License-Identifier: MIT
//! Check two Rayon latches with known capture and return sizes.
//! External callbacks declare type boundaries only. This code never runs.
#![allow(dead_code)]
use rayon::ThreadPool;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
pub struct Owner(NonNull<AtomicUsize>);
unsafe impl Send for Owner {}
extern "Rust" {
    fn release(a: &mut Owner);
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            unsafe {
                release(self);
            }
        }
    }
}
pub enum Item {
    Done(u128, String, [u64; 8]),
    Text(String),
    Pair(String, String),
    Code(u64),
}
use std::mem::ManuallyDrop;

#[repr(C)]
pub struct Row {
    pub data: Vec<u8>,
    pub count: usize,
    pub o: ManuallyDrop<Owner>,
}
impl Drop for Row {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.o) }
    }
}
pub struct Auto {
    pub o: Owner,
    pub data: Vec<u8>,
    pub count: usize,
}

const _: () = {
    assert!(std::mem::size_of::<Option<Row>>() == 40);
    assert!(std::mem::offset_of!(Row, o) == 32);
};
// The two argument partitions test whether a 16-byte capture is unique.
// Optional and required results share code for cleaning up the closure.
// Auto lets the compiler select layout and drop order.
macro_rules! example {
    ($module:ident,$run:ident,$job:ident,$external:ident,$result:ty,$($arg:ident:$ty:ty),+) => {
        mod $module {
            use super::*;
            pub struct Input(Vec<Vec<Item>>, $($ty),+);
            const _: () = assert!(std::mem::size_of::<Input>() == 88);
            #[inline(never)]
            pub fn $run(x:Input)->$result {
                extern "Rust" {fn $external(x:Input)->$result;}
                unsafe { $external(x) }
            }
            #[no_mangle]
            pub fn $job(pool:&ThreadPool,a0:Vec<Vec<Item>>,$($arg:$ty),+)->$result{
                pool.install(#[inline(never)] move || $run(Input(a0,$($arg),+)))
            }
        }
    };
}
example!(m0,run0,work0,external0,Option<Row>,a1:[u64;2],a2:[u64;6]);
example!(m1,run1,work1,external1,Option<Row>,a1:u64,a2:u64,a3:[u64;6]);
example!(m4,run4,work4,external4,Row,a1:[u64;2],a2:[u64;6]);
example!(m5,run5,work5,external5,Row,a1:u64,a2:u64,a3:[u64;6]);
example!(m8,run8,work8,external8,Option<Auto>,a1:[u64;2],a2:[u64;6]);
example!(m9,run9,work9,external9,Option<Auto>,a1:u64,a2:u64,a3:[u64;6]);
example!(m12,run12,work12,external12,Auto,a1:[u64;2],a2:[u64;6]);
example!(m13,run13,work13,external13,Auto,a1:u64,a2:u64,a3:[u64;6]);
