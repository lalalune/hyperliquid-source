//! Static codegen probe. Use the three widths observed entering rehash_in_place.
#[inline(never)]
unsafe fn exchange(a: *mut u8, b: *mut u8, n: usize) {
    // SAFETY: the callers supply disjoint buffers of at least n bytes.
    unsafe { std::ptr::swap_nonoverlapping(a, b, n) }
}

macro_rules! probe {
    ($name:ident, $width:literal) => {
        /// # Safety
        /// Pointers must address disjoint writable arrays of the declared width.
        #[no_mangle]
        pub unsafe fn $name(a: *mut [u8; $width], b: *mut [u8; $width]) {
            unsafe { exchange(a.cast(), b.cast(), $width) }
        }
    };
}

probe!(wide, 216);
probe!(medium, 32);
probe!(small, 20);
