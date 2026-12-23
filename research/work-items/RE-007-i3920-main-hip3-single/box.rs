// Only the weight of the allocation failure path is isolated from the reader.
// The whole crate uses the standard global allocator.
fn reserve_box(layout: std::alloc::Layout) -> *mut u8 {
    assert_ne!(layout.size(), 0);
    // SAFETY: Layout is valid and size is nonzero.
    let raw = unsafe { std::alloc::alloc(layout) };
    if raw.is_null() {
        std::hint::cold_path();
        std::alloc::handle_alloc_error(layout)
    }
    raw
}

#[inline(always)]
fn decode_box<T>(value: T) -> Box<T> {
    let layout = std::alloc::Layout::new::<T>();
    if layout.size() == 0 {
        return Box::new(value);
    }
    let raw = reserve_box(layout).cast::<T>();
    // SAFETY: The global allocator just supplied a non-null allocation
    // for T, exclusively owned here. Move the value in once, then give
    // the allocation and the initialized value to the Box.
    unsafe {
        raw.write(value);
        Box::from_raw(raw)
    }
}
