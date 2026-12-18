//! The part of the stable allocator interface that hashbrown 0.15.2 imports. Zero-size requests never reach the heap.
pub mod alloc {
    use std::alloc::Layout;
    use std::ptr::NonNull;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AllocError;
    /// # Safety
    /// Returned blocks must stay valid until deallocated.
    pub unsafe trait Allocator {
        fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError>;
        /// # Safety
        /// `ptr` must come from `allocate` with the same layout.
        unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout);
    }
    #[derive(Clone, Copy, Default, Debug)]
    pub struct Global;
    unsafe impl Allocator for Global {
        #[inline]
        fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
            let p = if layout.size() == 0 { NonNull::new(layout.align() as *mut u8) } else { NonNull::new(unsafe { std::alloc::alloc(layout) }) };
            Ok(NonNull::slice_from_raw_parts(p.ok_or(AllocError)?, layout.size()))
        }
        #[inline]
        unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
            if layout.size() != 0 { unsafe { std::alloc::dealloc(ptr.as_ptr(), layout) } }
        }
    }
}
