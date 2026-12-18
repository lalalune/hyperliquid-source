use messages::Task;
use std::hint::black_box;
use tokio::sync::mpsc::UnboundedReceiver;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(std::ptr::drop_in_place::<Task> as *const ());
    black_box(std::ptr::drop_in_place::<UnboundedReceiver<Task>> as *const ());
}
