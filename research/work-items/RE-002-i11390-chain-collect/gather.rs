// SPDX-License-Identifier: MIT
//! Compile-only ownership model for a two-source collection. Never execute.
//! Row layout from RE-002-i11390-sysroot-dec25-w1/harness/chain.rs.
#![allow(dead_code)]
use std::mem::size_of;
#[cfg(not(native))]
use std::mem::ManuallyDrop;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

type H = [u8; 32];
/// Two-variant enum with a u64 tag, so its tag niche is preferred over a Vec capacity niche.
pub enum K<const N: usize> {
    A([u64; N]),
    B([u64; N]),
}
pub struct Leg {
    k: K<4>,
    v: Option<Vec<H>>,
}
pub struct WideHalf {
    a: Option<Vec<H>>,
    b: Option<Leg>,
    m: Option<K<8>>,
    k: K<6>,
    c: [u64; 10],
}
#[repr(C)]
pub struct Row {
    halves: [WideHalf; 2],
    rest: [u64; 7],
}
const _: () = assert!(size_of::<Row>() == 0x288);
// An absent iterator has a null allocation. Otherwise start..end is
// its remaining initialized slice, with the allocation tracked separately.
#[repr(C)]
struct Span {
    buf: *mut Row,
    start: *mut Row,
    cap: usize,
    end: *mut Row,
}
#[repr(C)]
pub struct Inputs {
    left: Span,
    right: Span,
}
impl Inputs {
    #[inline(always)]
    fn count(&self) -> usize {
        unsafe {
            match (self.left.buf.is_null(), self.right.buf.is_null()) {
                (false, false) => self.left.len().saturating_add(self.right.len()),
                (false, true) => self.left.len(),
                (true, false) => self.right.len(),
                _ => 0,
            }
        }
    }
}
#[inline(never)]
unsafe fn drop_rows(rows: &mut [Row]) {
    extern "Rust" {
        fn release(rows: &mut [Row]);
    }
    release(rows);
}
// Keep the allocation alive through a possibly unwinding slice drop.
struct Buffer<'a>(&'a mut Span);
impl Drop for Buffer<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0.cap != 0 {
                let bytes = self.0.cap.unchecked_mul(size_of::<Row>());
                std::alloc::dealloc(
                    self.0.buf.cast(),
                    std::alloc::Layout::from_size_align_unchecked(bytes, 8),
                );
            }
        }
    }
}
impl Span {
    #[inline(always)]
    unsafe fn len(&self) -> usize {
        self.end.offset_from_unsigned(self.start)
    }
    #[inline(always)]
    unsafe fn clear(&mut self) {
        let rows = std::slice::from_raw_parts_mut(self.start, self.len());
        let _buffer = Buffer(self);
        drop_rows(rows);
    }
}
struct Initial<'a>(&'a mut Span);
impl Drop for Initial<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        if !self.0.buf.is_null() {
            unsafe { self.0.clear() }
        }
    }
}
impl Drop for Inputs {
    #[inline(never)]
    fn drop(&mut self) {
        let _b = Initial(&mut self.right);
        let _a = Initial(&mut self.left);
    }
}
#[repr(C)]
struct Write<'a> {
    len: &'a mut usize,
    n: usize,
    buf: *mut Row,
}
// Model the call boundary only. The registered Chain::fold is checked
// separately by the replay. No external function is linked.
#[inline(never)]
unsafe fn fold(inputs: Inputs, write: Write<'_>) {
    extern "Rust" {
        fn finish(inputs: Inputs, write: Write<'_>);
    }
    finish(inputs, write);
}
#[inline(always)]
unsafe fn extend(out: &mut Vec<Row>, input: Inputs) {
    out.reserve(input.count());
    let buf = out.as_mut_ptr();
    let n = out.len();
    // Pinned Vec ABI only. The compiled getter below checks this offset.
    let len = &mut *(out as *mut Vec<Row> as *mut [usize; 3])
        .cast::<usize>()
        .add(2);
    fold(input, Write { len, n, buf });
}
/// # Safety
/// Both inputs must be unique initialized iterator records or absent.
/// A present iterator owns the allocation and each remaining row.
/// This model assumes the pinned Vec layout and an unwinding drop ABI.
#[cfg(not(native))]
#[no_mangle]
pub unsafe fn gather(mut input: ManuallyDrop<Inputs>) -> Vec<Row> {
    let n = input.count();
    let b = Before(&mut input);
    let mut out = Vec::with_capacity(n);
    std::mem::forget(b);
    extend(&mut out, ManuallyDrop::into_inner(input));
    out
}

// Before transfer, allocation failure must release both sides. The
// remainder guard also handles an unwind in the first slice destructor.
struct Before<'a>(&'a mut Inputs);
impl Drop for Before<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        let right = Remainder(&mut self.0.right);
        if !self.0.left.buf.is_null() {
            unsafe { self.0.left.clear() }
        }
        std::mem::forget(right);
        if !self.0.right.buf.is_null() {
            unsafe { self.0.right.clear() }
        }
    }
}

// Keep the allocator and reserve helpers shared across element sizes.
#[no_mangle]
pub fn reserve(v: &mut Vec<u8>, n: usize) {
    v.reserve(n)
}
#[no_mangle]
pub fn caps(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}
#[no_mangle]
#[cfg(native)]
pub fn vec_len(v: &Vec<Row>) -> usize {
    v.len()
}

struct Remainder<'a>(&'a mut Span);
impl Drop for Remainder<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        if !self.0.buf.is_null() {
            unsafe { finish_one(self.0) }
        }
    }
}
#[inline(never)]
unsafe fn finish_one(side: &mut Span) {
    side.clear();
}

// Independently compile an unmodified standard collection for comparison.
#[cfg(native)]
#[no_mangle]
pub fn gather(it: std::iter::Chain<std::vec::IntoIter<Row>, std::vec::IntoIter<Row>>) -> Vec<Row> {
    it.collect()
}
