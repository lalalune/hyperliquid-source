//! Emit both ABI variants in separate compilations. Never linked.
#[path = "../../../../src/node115-restart-delay/comparison/task.rs"]
mod task;
fn main() {
    #[cfg(place)]
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(std::mem::drop::<std::io::Error> as *const ());
}
