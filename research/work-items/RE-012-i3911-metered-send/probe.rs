mod channel;
use channel::Sender;
use messages::{PeerView, Stored, Task};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn roots() {
    messages::channel_users();
    messages::map_users();
    black_box(std::ptr::drop_in_place::<Sender<Task>> as *const ());
    black_box(std::ptr::drop_in_place::<Sender<Stored>> as *const ());
    black_box(std::ptr::drop_in_place::<Sender<PeerView>> as *const ());
    black_box(Sender::<Task>::send_status as *const ());
    black_box(Sender::<Stored>::send_status as *const ());
    black_box(Sender::<PeerView>::send_status as *const ());
}
fn main() {
    roots()
}
