#[path = "../RE-011-i3922-simulation-jobs/harness.rs"]
mod jobs;
use jobs::Work;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn worker<const C: bool>(w: Work<C>) -> Vec<u8> {
    black_box(w);
    black_box(Vec::new())
}
fn retain<F: FnOnce() -> Vec<u8> + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, Vec<u8>> as fn(F) -> _);
}
fn start<const C: bool>(w: Work<C>) {
    retain(move || worker(w))
}
fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(start::<true> as fn(_) -> _);
    black_box(start::<false> as fn(_) -> _);
}
