#[path = "../RE-008-node115-consensus-writer-depth/cleanup.rs"]
pub mod views;
use std::sync::Arc;
pub type Pair = (Arc<views::Envelope>, Arc<Vec<views::Entry>>);
#[inline(never)]
pub fn retain_arcs() {
    std::hint::black_box(std::ptr::drop_in_place::<Arc<views::Envelope>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Arc<Vec<views::Entry>>> as *const ());
}
