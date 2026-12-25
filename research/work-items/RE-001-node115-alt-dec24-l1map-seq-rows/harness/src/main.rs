//! Links the reader library, so that ThinLTO runs over it. Never executed.
mod alloc;
fn main() {
    std::hint::black_box(seq_rows::all as *const ());
}
