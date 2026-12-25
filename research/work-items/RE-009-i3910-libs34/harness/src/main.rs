// MIT. Retain the real Alloy, serde and const-oid specializations.
use alloy_consensus::{
    transaction::RlpEcdsaEncodableTx, EthereumTxEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip7702,
};
use alloy_eips::eip2718::Encodable2718;
use const_oid::ObjectIdentifier;
use rmp_serde::decode::Error;
use std::fmt::Debug;

include!("../../../RE-011-evm-state-rmp-3197450/db.rs");
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

type Envelope = EthereumTxEnvelope<TxEip4844>;

fn retain<T: RlpEcdsaEncodableTx>() {
    black_box(T::tx_hash_with_type as *const ());
}

#[inline(never)]
fn missing(field: &'static str) -> Result<EvmDb, Error> {
    serde::__private228::de::missing_field(field)
}

#[inline(never)]
fn plain(field: &'static str) -> Result<(), Error> {
    Err(serde::de::Error::missing_field(field))
}

fn main() {
    retain::<TxEip2930>();
    retain::<TxEip1559>();
    retain::<TxEip7702>();
    retain::<TxEip4844>();
    black_box(Envelope::encode_2718 as *const ());
    black_box(missing as *const ());
    // Keeping the second format prevents constant propagation of a single template into custom.
    black_box(<Error as serde::de::Error>::duplicate_field as *const ());
    black_box(plain as *const ());
    black_box(<ObjectIdentifier as Debug>::fmt as *const ());
    black_box(<&ObjectIdentifier as Debug>::fmt as *const ());
}
