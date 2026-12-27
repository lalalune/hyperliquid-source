//! Offline code generation probe for the #115 block clone callers.
#![allow(dead_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alloy_consensus::{BlockBody, EthereumTxEnvelope, Header, TxEip4844};
use alloy_primitives::B256;
use once_cell::sync::OnceCell;
use std::hint::black_box;

type Tx = EthereumTxEnvelope<TxEip4844>;

// The public alloy_consensus 2.1.1 Header fields, declared locally to
// exercise same-crate derive inlining. Check every offset below.
#[cfg(feature = "external-header")]
type CachedHeader = Header;
#[cfg(not(feature = "external-header"))]
#[derive(Clone)]
struct CachedHeader {
    parent_hash: B256,
    ommers_hash: B256,
    beneficiary: alloy_primitives::Address,
    state_root: B256,
    transactions_root: B256,
    receipts_root: B256,
    logs_bloom: alloy_primitives::Bloom,
    difficulty: alloy_primitives::U256,
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: alloy_primitives::Bytes,
    mix_hash: B256,
    nonce: alloy_primitives::B64,
    base_fee_per_gas: Option<u64>,
    withdrawals_root: Option<B256>,
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    parent_beacon_block_root: Option<B256>,
    requests_hash: Option<B256>,
    block_access_list_hash: Option<B256>,
    slot_number: Option<u64>,
}

#[derive(Clone)]
struct SealedHeader {
    hash: OnceCell<B256>,
    header: CachedHeader,
}

#[derive(Clone)]
struct SealedBlock {
    header: SealedHeader,
    body: BlockBody<Tx>,
}

const _: () = {
    assert!(size_of::<Header>() == 0x300);
    assert!(size_of::<CachedHeader>() == size_of::<Header>());
    macro_rules! same_fields {
        ($($field:ident),*) => {
            $(assert!(std::mem::offset_of!(CachedHeader, $field) == std::mem::offset_of!(Header, $field));)*
        }
    }
    same_fields!(
        parent_hash,
        ommers_hash,
        beneficiary,
        state_root,
        transactions_root,
        receipts_root,
        logs_bloom,
        difficulty,
        number,
        gas_limit,
        gas_used,
        timestamp,
        extra_data,
        mix_hash,
        nonce,
        base_fee_per_gas,
        withdrawals_root,
        blob_gas_used,
        excess_blob_gas,
        parent_beacon_block_root,
        requests_hash,
        block_access_list_hash,
        slot_number
    );
    assert!(size_of::<Tx>() == 0x150);
    assert!(size_of::<SealedBlock>() == 0x378);
    assert!(std::mem::offset_of!(SealedHeader, hash) == 0x300);
    assert!(std::mem::offset_of!(SealedBlock, body) == 0x330);
    assert!(std::mem::offset_of!(BlockBody<Tx>, transactions) == 0);
    assert!(std::mem::offset_of!(BlockBody<Tx>, ommers) == 0x18);
    assert!(std::mem::offset_of!(BlockBody<Tx>, withdrawals) == 0x30);
};

#[inline(never)]
fn copy_to(src: &SealedBlock, dest: &mut Option<SealedBlock>) {
    *dest = Some(src.clone());
}

#[inline(never)]
fn append(src: &SealedBlock, dest: &mut Vec<SealedBlock>) {
    dest.push(src.clone());
}

fn main() {
    black_box(append as fn(&_, &mut _));
    black_box(copy_to as fn(&_, &mut _));
    black_box(<Vec<Tx> as Clone>::clone as fn(&_) -> _);
    black_box(<Vec<Header> as Clone>::clone as fn(&_) -> _);
}
