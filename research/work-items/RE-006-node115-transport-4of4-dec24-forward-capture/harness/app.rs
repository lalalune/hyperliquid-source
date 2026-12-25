//! Program around the capture crate; never linked or run.
#[global_allocator]
static H: heap::J = heap::J;
fn main() {
    capture::keep();
}
