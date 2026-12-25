//! Compile for static object inspection. The retained methods use the row
//! types of SetUsdcEvmContract::Rows and keep the shared iterator visible.
#![forbid(unsafe_code)]
use node115_alt_trading_action_deserialize::{types::Address, vote_global::SetUsdcEvmContract};
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = assert!(std::mem::size_of::<(Address, u64)>() == 32);
const _: () = assert!(std::mem::size_of::<SetUsdcEvmContract>() == 32);

fn main() {
    black_box(drop_in_place::<SetUsdcEvmContract> as *const ());
    black_box(<IntoIter<Address, u64> as Iterator>::next as *const ());
    #[cfg(peer)]
    {
        black_box(<IntoIter<Address, u64> as DoubleEndedIterator>::next_back as *const ());
        black_box(drop_in_place::<std::collections::BTreeMap<Address, u64>> as *const ());
    }
}
