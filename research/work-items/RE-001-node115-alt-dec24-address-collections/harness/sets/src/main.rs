//! Links the reader library, so that ThinLTO runs over it. Never executed.
mod alloc;
fn main() {
    std::hint::black_box((addr_set::all as *const (), addr_set::other as *const ()));
}
