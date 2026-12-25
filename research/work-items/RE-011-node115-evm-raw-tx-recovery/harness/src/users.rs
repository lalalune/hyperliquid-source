//! Second users of helpers that the node keeps as functions of their own.
use alloy_consensus::{SignableTransaction, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_primitives::{Signature, B256};
use std::hint::black_box;

#[inline(never)]
pub fn keep() {
    black_box(<TxLegacy as SignableTransaction<Signature>>::encoded_for_signing as *const ());
    black_box(<TxEip2930 as SignableTransaction<Signature>>::encoded_for_signing as *const ());
    black_box(<TxEip1559 as SignableTransaction<Signature>>::encoded_for_signing as *const ());
    black_box(<TxEip7702 as SignableTransaction<Signature>>::encoded_for_signing as *const ());
    black_box(<TxEip4844 as SignableTransaction<Signature>>::signature_hash as *const ());
    black_box(std::ptr::drop_in_place::<TxEip4844> as *const ());
    black_box(std::ptr::drop_in_place::<TxEip7702> as *const ());
    black_box(std::ptr::drop_in_place::<crate::error::EthApiError> as *const ());
    black_box(hash as *const ());
}
#[inline(never)]
fn hash(v: Vec<u8>) -> B256 {
    alloy_primitives::keccak256(v)
}
