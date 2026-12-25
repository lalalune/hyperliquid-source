#![forbid(unsafe_code)]
#![allow(dead_code)]

mod transaction;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[used]
static TRANSACTION: unsafe fn(*mut transaction::TransactionWire) =
    std::ptr::drop_in_place::<transaction::TransactionWire>;

fn main() {
    println!("TransactionWire={} SignedAuthorization={} retained={}",
        std::mem::size_of::<transaction::TransactionWire>(),
        std::mem::size_of::<alloy_eips::eip7702::SignedAuthorization>(),
        std::mem::size_of::<transaction::Retained>());
    std::hint::black_box(TRANSACTION);
}
