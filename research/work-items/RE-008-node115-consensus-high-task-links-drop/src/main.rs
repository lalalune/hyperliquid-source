use messages::*;
use tokio::sync::mpsc::{UnboundedReceiver,UnboundedSender};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// Only drop-bearing offsets are observed; padding contents are unknown.
#[repr(C)]
pub struct TaskLinks {
 pub receiver: UnboundedReceiver<Task>,
 pub counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
 pub unknown16: [u64;2],
 pub links: Links,
 pub unknown88: [u64;3],
 pub sender: Counted<UnboundedSender<Task>>,
}
fn main() {
 black_box(std::ptr::drop_in_place::<TaskLinks> as unsafe fn(*mut TaskLinks));
 black_box(std::ptr::drop_in_place::<UnboundedReceiver<Task>> as unsafe fn(*mut UnboundedReceiver<Task>));
 black_box(std::ptr::drop_in_place::<Links> as unsafe fn(*mut Links));
 black_box(std::ptr::drop_in_place::<Counted<UnboundedSender<Task>>> as unsafe fn(*mut Counted<UnboundedSender<Task>>));
 messages::channel_users();
}

#[cfg(test)]
mod tests {
 use super::*;
 #[test]
 fn target_drop_field_offsets() {
  assert_eq!(std::mem::offset_of!(TaskLinks, receiver),0);
  assert_eq!(std::mem::offset_of!(TaskLinks, counter),8);
  assert_eq!(std::mem::offset_of!(TaskLinks, links),0x20);
  assert_eq!(std::mem::offset_of!(TaskLinks, sender),0x70);
 }
}
