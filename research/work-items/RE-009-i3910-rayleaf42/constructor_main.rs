// MIT. Preserve actual leaf construction in a post-ThinLTO caller.
include!("construct.rs");
fn main() {
    std::hint::black_box(fresh as *const ());
}
