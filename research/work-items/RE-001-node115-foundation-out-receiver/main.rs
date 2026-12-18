use std::hint::black_box;
use tokio::sync::mpsc;
use up::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Receiver(
    pub mpsc::UnboundedReceiver<Message>,
    pub std::sync::Arc<std::sync::atomic::AtomicU64>,
);
fn main() {
    users();
    map_users();
    channel_users();
    black_box(std::ptr::drop_in_place::<Message> as *const ());
    black_box(std::ptr::drop_in_place::<Receiver> as *const ());
}
