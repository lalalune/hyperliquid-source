//! Links the library, so that ThinLTO runs over it. Never executed.
mod alloc;
fn main() {
    std::hint::black_box((summary_rows::merge as *const (), summary_rows::count as *const ()));
}
