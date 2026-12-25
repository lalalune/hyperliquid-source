// MIT. Both library variants are evaluated before target comparison.
include!(env!("ALLOCATOR"));
fn main() {
    #[cfg(mini)]
    std::hint::black_box(number::read as *const ());
    #[cfg(census)]
    std::hint::black_box(number::exercise_all as *const ());
}
