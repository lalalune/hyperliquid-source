// Separate the outer collection from the one owned by its elements.
macro_rules! children {
    ($name:ident, $element:ty) => {
        #[repr(transparent)]
        struct $name(Vec<std::mem::ManuallyDrop<$element>>);

        impl Drop for $name {
            #[inline(always)]
            fn drop(&mut self) {
                let len = self.0.len();
                let ptr = self.0.as_mut_ptr().cast::<$element>();
                // SAFETY: ManuallyDrop has the element layout. The private
                // vector holds len initialized values. Slice drop handles
                // unwind and Vec frees storage without dropping values again.
                unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(ptr, len)) }
            }
        }
    };
}
children!(Nested, Prefix);
