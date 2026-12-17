#![no_std]
extern crate alloc as std_alloc;

pub mod alloc {
    use core::ptr::NonNull;
    pub use std_alloc::alloc::Layout;

    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    pub struct AllocError;

    pub unsafe trait Allocator {
        fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError>;
        unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout);
    }

    #[derive(Copy, Clone, Default, Debug)]
    pub struct Global;

    unsafe impl Allocator for Global {
        #[inline]
        fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
            let ptr = if layout.size() == 0 {
                layout.dangling_ptr()
            } else {
                let raw = unsafe { std_alloc::alloc::alloc(layout) };
                NonNull::new(raw).ok_or(AllocError)?
            };
            Ok(NonNull::slice_from_raw_parts(ptr, layout.size()))
        }

        #[inline]
        unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
            if layout.size() != 0 {
                unsafe { std_alloc::alloc::dealloc(ptr.as_ptr(), layout) };
            }
        }
    }
}
