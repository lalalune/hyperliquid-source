fn main() {
    std::hint::black_box(sort_ccc::sort_slice_by_ccc as *const ());
    #[cfg(any(companion = "few", companion = "many"))]
    std::hint::black_box(sort_float88::companion as *const ());
    std::hint::black_box(sort_float88::rows as *const ());
    std::hint::black_box(sort_float88::discard as *const ());

}
