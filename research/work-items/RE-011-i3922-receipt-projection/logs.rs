//! RE-011 #3922. Expose typed receipt and log destructors without invoking them.
use alloy_rpc_types_eth::{Log, TransactionReceipt};
use std::hint::black_box;
use std::ops::ControlFlow;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(drop_in_place::<ControlFlow<ControlFlow<TransactionReceipt>>> as unsafe fn(*mut _));
    black_box(drop_in_place::<Vec<Log>> as unsafe fn(*mut _));
    black_box(drop_in_place::<Log> as unsafe fn(*mut _));
    #[cfg(separate)]
    black_box(drop_in_place::<TransactionReceipt> as unsafe fn(*mut _));
}
