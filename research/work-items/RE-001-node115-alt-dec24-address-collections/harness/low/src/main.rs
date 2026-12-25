//! Links the library, so that ThinLTO runs over it. Never executed.
mod alloc;
fn main() {
    std::hint::black_box(low_value::State::low as *const ());
}
