use links_up::*;
use std::hint::black_box;
use tokio::sync::mpsc::UnboundedSender;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Plain = Counted<UnboundedSender<Frame>>;
#[inline(never)]
fn release(l: Links) {
    drop(l)
}
#[inline(never)]
fn release_plain(p: Plain) {
    drop(p)
}
fn main() {
    black_box(release as fn(Links));
    black_box(release_plain as fn(Plain));
    black_box(std::ptr::drop_in_place::<Links> as unsafe fn(*mut Links));
    black_box(std::ptr::drop_in_place::<Plain> as unsafe fn(*mut Plain));
}
