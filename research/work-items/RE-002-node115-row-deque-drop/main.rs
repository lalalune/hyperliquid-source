#![allow(dead_code)]
//! Compile-only VecDeque drop model. Layout and allocator adapted from
//! RE-002-node115-p08-order-row-box-drop/probe/main.rs.
use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn _rjem_malloc(s: usize) -> *mut u8;
    fn _rjem_mallocx(s: usize, f: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32);
}
struct J;
#[inline]
fn fl(l: &Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for J {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = fl(&l);
        if f == 0 {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), f)
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), fl(&l))
    }
}
#[global_allocator]
static G: J = J;
pub enum K<const N: usize> {
    A([u64; N]),
    B([u64; N]),
}
pub struct Leg {
    k: K<4>,
    v: Storage,
}
pub struct Half {
    a: Option<Vec<H>>,
    b: Option<Leg>,
    m: Option<K<8>>,
    c: [u64; 16],
}
pub struct Row {
    k: K<5>,
    s1: Half,
    s2: Half,
    x: u64,
}
#[repr(C)]
struct Batch(u64, Vec<Row>);
type Queue = std::collections::VecDeque<Batch>;
#[used]
#[no_mangle]
static KEEP: unsafe fn(*mut Queue) = std::ptr::drop_in_place::<Queue>;
fn main() {}

#[cfg(not(wrong_width))]
type H = [u8; 32];
#[cfg(wrong_width)]
type H = [u8; 16];

#[cfg(wrong_option)]
type Storage = Option<Vec<H>>;

#[cfg(not(wrong_option))]
#[repr(C)]
struct Storage {
    capacity: isize,
    ptr: *mut H,
    length: usize,
}

#[cfg(not(wrong_option))]
impl From<Option<Vec<H>>> for Storage {
    fn from(value: Option<Vec<H>>) -> Self {
        match value {
            None => Self {
                capacity: isize::MIN,
                ptr: std::ptr::null_mut(),
                length: 0,
            },
            Some(v) => {
                let (ptr, length, cap) = v.into_raw_parts();
                Self {
                    capacity: cap as isize,
                    ptr,
                    length,
                }
            }
        }
    }
}

#[cfg(not(wrong_option))]
impl Drop for Storage {
    #[inline]
    fn drop(&mut self) {
        if self.capacity > 0 {
            // SAFETY: a positive capacity represents sole ownership of the
            // three raw parts of a Vec<H>. H has no element destructor.
            // Empty buffers without allocation and None need no release.
            unsafe {
                drop(Vec::from_raw_parts(
                    self.ptr,
                    self.length,
                    self.capacity as usize,
                ))
            }
        }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Batch>() == 32);
    assert!(offset_of!(Batch, 1) == 8);
    assert!(size_of::<Row>() == 632);
    assert!(size_of::<Half>() == 288);
    assert!(offset_of!(Row, s1) == 48);
    assert!(offset_of!(Row, s2) == 336);
    assert!(offset_of!(Half, b) == 0);
    assert!(offset_of!(Half, a) == 136);
    assert!(offset_of!(Leg, v) == 40);
};
