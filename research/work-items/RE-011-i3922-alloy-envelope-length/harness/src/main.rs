use alloy_consensus::{EthereumTxEnvelope, TxEip4844, transaction::SignerRecoverable};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn r1(t: &EthereumTxEnvelope<TxEip4844>) -> Result<alloy_primitives::Address, alloy_consensus::crypto::RecoveryError> { t.recover_signer_unchecked() }
#[inline(never)]
pub fn r2(t: &EthereumTxEnvelope<TxEip4844>) -> Result<alloy_primitives::Address, alloy_consensus::crypto::RecoveryError> { t.recover_signer() }
#[inline(never)]
pub fn k0(v: Vec<u8>) -> alloy_primitives::B256 { alloy_primitives::keccak256(v) }
#[inline(never)]
pub fn k1(v: Vec<u8>) -> alloy_primitives::B256 { alloy_primitives::keccak256(v) }
#[inline(never)]
pub fn k2(v: Vec<u8>) -> alloy_primitives::B256 { alloy_primitives::keccak256(v) }
#[inline(never)]
pub fn k3(v: Vec<u8>) -> alloy_primitives::B256 { alloy_primitives::keccak256(v) }
#[inline(never)]
pub fn k4(v: Vec<u8>) -> alloy_primitives::B256 { alloy_primitives::keccak256(v) }
#[inline(never)]
pub fn k5(v: Vec<u8>) -> alloy_primitives::B256 { alloy_primitives::keccak256(v) }
#[inline(never)]
pub fn e1(t: &EthereumTxEnvelope<TxEip4844>) -> usize { alloy_rlp::Encodable::length(t) }
fn main() {
    for i in 0..6u8 { let v=black_box(vec![i]); black_box(match i {0=>k0(v),1=>k1(v),2=>k2(v),3=>k3(v),4=>k4(v),_=>k5(v)}); }
    let v: Vec<EthereumTxEnvelope<TxEip4844>> = black_box(Vec::new());
    for t in &v { let f=black_box(r1 as fn(&EthereumTxEnvelope<TxEip4844>)->Result<alloy_primitives::Address, alloy_consensus::crypto::RecoveryError>); black_box(f(black_box(t)).is_ok()); black_box(r2(black_box(t)).is_ok()); black_box(e1(t)); }
}
