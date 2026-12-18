#![forbid(unsafe_code)]
use node115_archive_block::{
    transaction::TransactionWire,
    wire::{ReceiptWire, SystemTxWire},
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<Vec<SystemTxWire>>();
    retain::<TransactionWire>();
    retain::<ReceiptWire>();
}
