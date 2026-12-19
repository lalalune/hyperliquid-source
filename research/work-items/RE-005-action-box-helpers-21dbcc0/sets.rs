//! Isolate the two owned iterators reached from NetChildVaultPositionsAction.
use node115_alt_trading_action_deserialize::{
    payloads::NetChildVaultPositionsAction,
    types::{Address, Asset},
};
use std::{collections::btree_set::IntoIter, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<NetChildVaultPositionsAction>();
    retain::<IntoIter<Asset>>();
    retain::<IntoIter<Address>>();
    black_box(IntoIter::<Asset>::next as fn(&mut _) -> _);
    black_box(IntoIter::<Address>::next as fn(&mut _) -> _);
}
