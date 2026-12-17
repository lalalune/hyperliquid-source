fn main() {
    #[cfg(any(companion = "few", companion = "many"))]
    std::hint::black_box(sort_eth::companion as *const ());
    std::hint::black_box(sort_eth::rows as *const ());
    #[cfg(any(companion = "few", companion = "many"))]
    std::hint::black_box(sort_u256::companion as *const ());
    std::hint::black_box(sort_u256::rows as *const ());
    #[cfg(any(companion = "few", companion = "many"))]
    std::hint::black_box(sort_admission::companion as *const ());
    std::hint::black_box(sort_admission::rows as *const ());
    #[cfg(any(companion = "few", companion = "many"))]
    std::hint::black_box(sort_name::companion as *const ());
    std::hint::black_box(sort_name::rows as *const ());
    #[cfg(any(companion = "few", companion = "many"))]
    std::hint::black_box(sort_pairs::companion as *const ());
    std::hint::black_box(sort_pairs::dates as *const ());
    std::hint::black_box(sort_pairs::float_addresses as *const ());
    std::hint::black_box(sort_pairs::float_indexes as *const ());
}
