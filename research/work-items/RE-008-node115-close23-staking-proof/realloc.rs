    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        unsafe extern "C" {
            fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
            fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
        }
        let new = unsafe { Layout::from_size_align_unchecked(size, layout.align()) };
        match flags(new) {
            0 => unsafe { _rjem_realloc(ptr, size) },
            f => unsafe { _rjem_rallocx(ptr, size, f) },
        }
    }
