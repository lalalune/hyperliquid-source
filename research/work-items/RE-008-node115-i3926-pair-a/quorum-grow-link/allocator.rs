// SPDX-License-Identifier: MIT
// Static archive only. All five symbols belong to the same allocator.
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
}

unsafe impl GlobalAlloc for J {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match fl(layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), fl(layout))
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
        // GlobalAlloc requires a valid new size with the original alignment.
        let new = Layout::from_size_align_unchecked(size, old.align());
        match fl(new) {
            0 => _rjem_realloc(ptr, size),
            flags => _rjem_rallocx(ptr, size, flags),
        }
    }
}
