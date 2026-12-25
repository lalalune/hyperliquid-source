use std::sync::{Arc, Weak};
trait Payload: Send + Sync {}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Arc<dyn Payload>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Weak<dyn Payload>> as *const ());
}

// Share the comparison allocator. No node data or native callbacks run.
#[path = "task.rs"]
mod task;
