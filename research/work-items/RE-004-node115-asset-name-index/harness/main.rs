//! Keeps the function reachable; the program is compiled only, never linked or run.
fn main() {
    std::hint::black_box(l1::names::asset_from_name as *const ());
}
