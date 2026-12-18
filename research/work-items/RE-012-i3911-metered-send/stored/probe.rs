//! Compile-only sender roots, with the mempool release kept out of line.
#[path = "../channel.rs"]
mod channel;
use channel::Sender;
use messages::{PeerView, Task};
use std::{hint::black_box, mem::ManuallyDrop};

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

#[repr(transparent)]
struct Stored(ManuallyDrop<messages::Stored>);

impl Drop for Stored {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the private field is initialized, never moved out and
        // released only here. ManuallyDrop suppresses automatic field drop.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
