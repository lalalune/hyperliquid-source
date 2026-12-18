#[inline(never)]
pub fn keep_errors<T>() {
    std::hint::black_box(size_of::<T>());
    std::hint::black_box(std::ptr::drop_in_place::<serde_json::Error> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
