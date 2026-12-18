use links_up::Links;
use messages::Task;
use std::sync::atomic::AtomicU64;
use std::{hint::black_box, sync::Arc};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
// Keep the counted task sender as one independently released field.
struct Pair(UnboundedSender<Task>, Arc<AtomicU64>, [u64; 3]);

#[repr(C)]
// Words with no observed drop are opaque. Field boundaries follow the capture.
struct Forward(
    UnboundedReceiver<Task>,
    Arc<AtomicU64>,
    [u64; 2],
    Links,
    [u64; 3],
    Pair,
);
const _: () = assert!(size_of::<Forward>() == 152);
fn main() {
    black_box(std::ptr::drop_in_place::<Task> as *const ());
    black_box(std::ptr::drop_in_place::<Forward> as *const ());
    black_box(std::ptr::drop_in_place::<Pair> as *const ());
    black_box(std::ptr::drop_in_place::<Links> as *const ());
    black_box(std::ptr::drop_in_place::<UnboundedReceiver<Task>> as *const ());
    black_box(links_up::kn as *const ());
    black_box(links_up::kf as *const ());
    black_box(links_up::kc as *const ());
}
