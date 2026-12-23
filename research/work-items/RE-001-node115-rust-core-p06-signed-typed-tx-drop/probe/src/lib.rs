//! Drop glue of signed typed transactions (node 115 0x3f2ed20).
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod signed {
    use super::black_box;
    use alloy_consensus::{EthereumTypedTransaction, Signed, TxEip4844, TxEip4844Variant};

    #[inline(never)]
    pub fn keep() {
        black_box(std::ptr::drop_in_place::<Signed<EthereumTypedTransaction<TxEip4844>>> as *const ());
        black_box(std::ptr::drop_in_place::<Signed<EthereumTypedTransaction<TxEip4844Variant>>> as *const ());
    }
}

pub mod parts {
    use super::black_box;
    use alloy_consensus::{TxEip1559, TxEip2930, TxLegacy};
    use alloy_eips::eip2930::AccessList;

    #[inline(never)]
    pub fn keep() {
        black_box(std::ptr::drop_in_place::<TxEip2930> as *const ());
        black_box(std::ptr::drop_in_place::<TxEip1559> as *const ());
        black_box(std::ptr::drop_in_place::<TxLegacy> as *const ());
        black_box(std::ptr::drop_in_place::<AccessList> as *const ());
    }
}
