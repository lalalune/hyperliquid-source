#[allow(dead_code)]
#[path = "../RE-010-i3912-voteexec-queue/queue.rs"]
mod queue;
use queue::{snapshot, Item, Queues};
use std::collections::VecDeque;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
#[allow(clippy::ptr_arg)]
fn vector(v: &Vec<Item>) -> Vec<Item> {
    v.clone()
}
#[inline(never)]
fn deque(q: &VecDeque<Item>) -> VecDeque<Item> {
    q.clone()
}
fn main() {
    black_box(vector as fn(&Vec<Item>) -> Vec<Item>);
    black_box(deque as fn(&VecDeque<Item>) -> VecDeque<Item>);
    black_box(Queues::apply_ee as fn(&mut Queues, bool));
    black_box(snapshot as fn(&Queues) -> Queues);
}
