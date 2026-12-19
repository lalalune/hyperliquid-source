#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
use std::sync::atomic::AtomicPtr;

// bytes::Bytes representation: vtable reference, pointer, length, shared data word; vtable slot 4 (+0x20) drops it.
pub struct BytesVtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
pub struct Bytes {
    pub vtable: &'static BytesVtable,
    pub ptr: *const u8,
    pub len: usize,
    pub data: AtomicPtr<()>,
}
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) }
    }
}
// Explicitly tagged result (tag word at +0) whose first variant holds a word and a Bytes (+0x10).
#[repr(C)]
pub struct Out {
    tag: u64,
    word: u64,
    value: std::mem::MaybeUninit<Bytes>,
}

impl Drop for Out {
    #[inline]
    fn drop(&mut self) {
        if self.tag == 0 {
            unsafe { self.value.assume_init_drop() }
        }
    }
}

#[repr(C)]
pub struct Row(Bytes, u64, Out);
#[repr(C)]
pub struct Ring {
    capacity: usize,
    buffer: *mut Row,
    head: usize,
    len: usize,
}
struct Release(*mut Ring, *mut Row);
impl Drop for Release {
    fn drop(&mut self) {
        unsafe {
            let cap = (*self.0).capacity;
            if cap != 0 {
                drop(Vec::from_raw_parts(self.1, 0, cap))
            }
        }
    }
}
#[no_mangle]
/// # Safety
/// p must own a live, valid ring with exactly len initialized rows.
/// Tag zero requires an initialized value. Consume once, including on unwind.
pub unsafe fn first(p: *mut Ring) {
    let (head, end, rest) = ranges(p);
    let base = (*p).buffer;
    let _release = Release(p, base);
    let back = std::ptr::slice_from_raw_parts_mut(base, rest);
    let front = std::ptr::slice_from_raw_parts_mut(base.add(head), end.wrapping_sub(head));
    struct Wrap(*mut [Row]);
    impl Drop for Wrap {
        fn drop(&mut self) {
            unsafe { std::ptr::drop_in_place(self.0) }
        }
    }
    let _wrap = Wrap(back);
    std::ptr::drop_in_place(front)
}

#[inline(always)]
unsafe fn ranges(p: *mut Ring) -> (usize, usize, usize) {
    if (*p).len == 0 {
        (0, 0, 0)
    } else {
        let cap = (*p).capacity;
        let h = (*p).head;
        let h = if h >= cap { h.wrapping_sub(cap) } else { h };
        let room = cap.wrapping_sub(h);
        if (*p).len <= room {
            (h, h.wrapping_add((*p).len), 0)
        } else {
            (h, cap, (*p).len.wrapping_sub(room))
        }
    }
}

#[test]
fn ring_ranges() {
    for capacity in 0..=32 {
        for head in 0..capacity.max(1) {
            for len in 0..=capacity {
                let mut r = Ring {
                    capacity,
                    buffer: std::ptr::null_mut(),
                    head,
                    len,
                };
                let (start, end, rest) = unsafe { ranges(&mut r) };
                let actual: Vec<_> = (start..end).chain(0..rest).collect();
                let expected: Vec<_> = (0..len).map(|i| (head + i) % capacity).collect();
                assert_eq!(actual, expected);
            }
        }
    }
}
