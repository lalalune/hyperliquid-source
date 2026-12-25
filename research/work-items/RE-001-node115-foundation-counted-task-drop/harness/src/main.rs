// SPDX-License-Identifier: MIT
// Drop glue of a boxed task together with a shared handle, node 115 0x15dbd20 (called from the tokio task dealloc
// 0x15e3550 and 0x15e5b00 and from 0x15dc990). Every type here is a layout stand-in: offsets come from the target.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use task_up::Shared;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Task {
    pub future: Pin<Box<dyn Future<Output = ()> + Send>>,
    pub shared: Arc<Shared>,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.shared.counters.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Takes the task by value: the argument pointer is noalias, so the handle is loaded once.
#[inline(never)]
pub fn discard(_task: Task) {}

fn main() {
    black_box(discard as fn(Task));
}
