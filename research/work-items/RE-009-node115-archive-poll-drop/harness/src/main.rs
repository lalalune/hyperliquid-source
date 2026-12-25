//! Destructor of the output of the block reader's blocking task. Only the machine code is compared; nothing is run.
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod evm;
mod row;
use evm::*;
use row::*;
use std::future::Future;
use std::ptr::drop_in_place as drop;
use tokio::task::JoinHandle;

type Out = Result<BlockAndReceipts, ReaderError>;

/// Further users of the row's destructors. They only keep these functions out of line and give their unit its size.
fn users() {
    std::hint::black_box([
        drop::<std::collections::btree_map::IntoIter<Address, Inner>> as *const (),
        drop::<Transaction> as *const (),
        drop::<Vec<Transaction>> as *const (),
        drop::<Vec<Option<Receipt>>> as *const (),
        drop::<[(Input, Output)]> as *const (),
        drop::<std::collections::btree_map::IntoIter<Input, Output>> as *const (),
        drop::<Vec<TransactionSigned>> as *const (),
        drop::<Vec<Header>> as *const (),
        drop::<BlockAndReceipts> as *const (),
        drop::<Out> as *const (),
        drop::<Vec<BlockAndReceipts>> as *const (),
    ]);
}
fn main() {
    std::hint::black_box(JoinHandle::<Out>::poll as fn(_, _) -> _);
    users();
}
