#![no_std]

type Ptr = *mut u8;

extern "C" {
    fn _rjem_malloc(size: usize) -> Ptr;
    fn _rjem_mallocx(size: usize, flags: i32) -> Ptr;
    fn _rjem_sdallocx(ptr: Ptr, size: usize, flags: i32);
    fn _rjem_realloc(ptr: Ptr, size: usize) -> Ptr;
    fn _rjem_rallocx(ptr: Ptr, size: usize, flags: i32) -> Ptr;
}

fn flags(size: usize, align: core::num::NonZeroUsize) -> i32 {
    if align.get() <= 16 && align.get() <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

#[no_mangle]
pub unsafe fn allocate(size: usize, align: core::num::NonZeroUsize) -> Ptr {
    match flags(size, align) {
        0 => _rjem_malloc(size),
        f => _rjem_mallocx(size, f),
    }
}

#[no_mangle]
pub unsafe fn release(ptr: Ptr, size: usize, align: core::num::NonZeroUsize) {
    _rjem_sdallocx(ptr, size, flags(size, align))
}

#[no_mangle]
pub unsafe fn resize(
    ptr: Ptr,
    _old_size: usize,
    align: core::num::NonZeroUsize,
    new_size: usize,
) -> Ptr {
    match flags(new_size, align) {
        0 => _rjem_realloc(ptr, new_size),
        f => _rjem_rallocx(ptr, new_size, f),
    }
}
