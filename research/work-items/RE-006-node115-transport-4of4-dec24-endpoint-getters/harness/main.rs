//! Program around the registry crate; never linked or run.
#[global_allocator]
static H: heap::J = heap::J;
fn main() {
    registry::keep();
}
