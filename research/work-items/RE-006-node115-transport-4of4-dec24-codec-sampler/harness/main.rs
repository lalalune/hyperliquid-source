//! Program around the recorder crate; never linked or run.
#[global_allocator]
static H: heap::J = heap::J;
fn main() {
    recorder::keep();
}
