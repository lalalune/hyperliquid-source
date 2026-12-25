//! Links the reader library, so that ThinLTO runs over it. Never executed.
mod alloc;
fn main() {
    std::hint::black_box(row_vec::all as *const ());
}
