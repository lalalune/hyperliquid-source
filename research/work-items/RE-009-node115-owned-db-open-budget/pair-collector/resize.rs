#[inline]
unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
    extern "C" {
        fn plain_resize(ptr: *mut u8, size: usize) -> *mut u8;
        fn aligned_resize(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    let requested = Layout::from_size_align_unchecked(size, old.align());
    let mode = flags(requested);
    if mode == 0 {
        plain_resize(ptr, size)
    } else {
        aligned_resize(ptr, size, mode)
    }
}
