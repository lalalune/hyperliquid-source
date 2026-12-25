use alloy_consensus::{BlockHeader, Header};
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, B256, B64, Bloom, Bytes, U256};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct R<'a>(pub &'a Header);

impl BlockHeader for R<'_> {
    fn parent_hash(&self) -> B256 { self.0.parent_hash }
    fn ommers_hash(&self) -> B256 { self.0.ommers_hash }
    fn beneficiary(&self) -> Address { self.0.beneficiary }
    fn state_root(&self) -> B256 { self.0.state_root }
    fn transactions_root(&self) -> B256 { self.0.transactions_root }
    fn receipts_root(&self) -> B256 { self.0.receipts_root }
    fn withdrawals_root(&self) -> Option<B256> { self.0.withdrawals_root }
    fn logs_bloom(&self) -> Bloom { self.0.logs_bloom }
    fn difficulty(&self) -> U256 { self.0.difficulty }
    fn number(&self) -> u64 { self.0.number }
    fn gas_limit(&self) -> u64 { self.0.gas_limit }
    fn gas_used(&self) -> u64 { self.0.gas_used }
    fn timestamp(&self) -> u64 { self.0.timestamp }
    fn mix_hash(&self) -> Option<B256> { Some(self.0.mix_hash) }
    fn nonce(&self) -> Option<B64> { Some(self.0.nonce) }
    fn base_fee_per_gas(&self) -> Option<u64> { self.0.base_fee_per_gas }
    fn blob_gas_used(&self) -> Option<u64> { self.0.blob_gas_used }
    fn excess_blob_gas(&self) -> Option<u64> { self.0.excess_blob_gas }
    fn parent_beacon_block_root(&self) -> Option<B256> { self.0.parent_beacon_block_root }
    fn requests_hash(&self) -> Option<B256> { self.0.requests_hash }
    fn block_access_list_hash(&self) -> Option<B256> { self.0.block_access_list_hash }
    fn slot_number(&self) -> Option<u64> { self.0.slot_number }
    fn extra_data(&self) -> &Bytes { &self.0.extra_data }
}

#[inline(never)]
pub fn f1(p: &BlobParams, e: u64) -> u128 { p.calc_blob_fee(e) }
#[inline(never)]
pub fn f2(a: u128, b: u128, c: u128) -> u128 { alloy_eips::eip4844::fake_exponential(a, b, c) }

fn main() {
    let h: &'static Header = Box::leak(Box::new(black_box(Header::default())));
    let r = R(h);
    let f: fn(&R<'static>, Option<BlobParams>) -> Option<u64> = <R<'static> as BlockHeader>::maybe_next_block_excess_blob_gas;
    let f = black_box(f);
    let p: Option<BlobParams> = black_box(Some(BlobParams::osaka()));
    black_box(f(black_box(&r), black_box(p)));
    black_box(f1(black_box(&BlobParams::osaka()), black_box(3)));
    black_box(f2(black_box(1), black_box(2), black_box(3)));
}
