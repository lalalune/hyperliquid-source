//! Unlinked Rust ABI experiment. Only the collector is compared.
//! No executable links this probe. The external count step must respect
//! the four-category cursor. Allocation and growth must return storage
//! aligned for u64, with room for all initialized elements and each new
//! element. Release takes that original pointer and the size in bytes.
use std::ptr::NonNull;

#[repr(C)]
pub struct Cursor<'a> {
    extra: &'a u8,
    owner: &'a u8,
    user: &'a [u8; 20],
    flag: &'a bool,
    front: usize,
    back: usize,
}

#[repr(C)]
pub struct Collector<'a> {
    cursor: Cursor<'a>,
    slot: &'a mut [u16; 56],
}

#[inline(never)]
fn step(cursor: &mut Cursor<'_>, state: &mut (), error: &mut [u16; 56]) -> (u8, u64) {
    extern "Rust" {
        fn advance(c: &mut Cursor<'_>, state: &mut (), error: &mut [u16; 56]) -> (u8, u64);
    }
    // The unlinked provider supplies the tag and product for this cursor.
    unsafe { advance(cursor, state, error) }
}

impl Cursor<'_> {
    #[track_caller]
    #[inline(always)]
    fn remaining(&self) -> usize {
        if self.front + self.back >= 4 {
            0
        } else {
            4 - self.front - self.back
        }
    }
}

impl Iterator for Collector<'_> {
    type Item = u64;
    #[inline]
    fn next(&mut self) -> Option<u64> {
        let (tag, n) = step(&mut self.cursor, &mut (), self.slot);
        // The cursor can return 0, 1 or 2. Only its low bit is live here.
        // SAFETY: the mask leaves exactly the two valid Boolean representations.
        if unsafe { std::mem::transmute::<u8, bool>(tag & 1) } {
            Some(n)
        } else {
            None
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = if self.slot[0] != 0x1a2 {
            0
        } else {
            self.cursor.remaining()
        };
        (0, Some(n))
    }
}

extern "C" {
    fn allocate(n: usize) -> *mut u64;
    fn release(p: *mut u64, n: usize, f: i32);
}

#[repr(C)]
pub struct Storage {
    cap: usize,
    ptr: NonNull<u64>,
}

#[repr(C)]
pub struct Values {
    buf: Storage,
    len: usize,
}

impl Drop for Values {
    fn drop(&mut self) {
        if self.buf.cap != 0 {
            unsafe { release(self.buf.ptr.as_ptr(), self.buf.cap.wrapping_mul(8), 0) }
        }
    }
}

#[inline(never)]
fn reserve(v: &mut Storage, len: usize, extra: usize, element: usize, align: usize) {
    extern "Rust" {
        fn do_reserve(v: &mut Storage, l: usize, n: usize, s: usize, a: usize);
    }
    // The unlinked growth contract preserves the prefix and updates the buffer.
    unsafe { do_reserve(v, len, extra, element, align) }
}
// If the hint fails, the pending cleanup can use the full length.
struct Full<'a>(&'a mut Values, usize);
impl Drop for Full<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: the sole constructor checks equality after at least one
        // insertion. This exclusive borrow spans only the hint calculation.
        unsafe { std::hint::assert_unchecked(self.0.buf.cap == self.1 && self.1 != 0) }
    }
}

#[inline(never)]
pub fn collect(mut it: Collector) -> Values {
    let Some(first) = it.next() else {
        return Values {
            buf: Storage {
                cap: 0,
                ptr: NonNull::dangling(),
            },
            len: 0,
        };
    };
    let (lo, _) = it.size_hint();
    let cap = std::cmp::max(4, lo.saturating_add(1));
    let ptr = NonNull::new(unsafe { allocate(cap * 8) }).unwrap_or_else(|| {
        extern "Rust" {
            fn failed(align: usize, n: usize) -> !;
        }
        unsafe { failed(8, 32) }
    });
    unsafe { ptr.as_ptr().write(first) };
    let mut out = Values {
        buf: Storage { cap, ptr },
        len: 1,
    };
    // The first advance is in place. Later advances use the moved iterator.
    let mut it = it;
    let mut len = out.len;
    let mut ptr = out.buf.ptr;
    while let Some(val) = it.next() {
        if len == out.buf.cap {
            let extra = {
                let _full = Full(&mut out, len);
                it.size_hint().0.saturating_add(1)
            };
            reserve(&mut out.buf, len, extra, 8, 8);
            ptr = out.buf.ptr;
        }
        // Allocation or reserve provides at least one free slot.
        unsafe {
            ptr.as_ptr().add(len).write(val);
            len = len.unchecked_add(1);
            out.len = len;
        }
    }
    out
}
// Preserve the five-argument reserve ABI.
pub static RESERVE: fn(&mut Storage, usize, usize, usize, usize) = reserve;
