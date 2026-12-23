//! Use the public EIP-7702 and EIP-4844 hash entry points in six consumers.
use alloy_consensus::{transaction::RlpEcdsaEncodableTx, TxEip7702};
use alloy_primitives::{Signature, TxHash};

type Hash<T> = fn(&T,&Signature) -> TxHash;

#[cfg(left)]
#[no_mangle]
pub static AUTH_LEFT: Hash<TxEip7702> = <TxEip7702 as RlpEcdsaEncodableTx>::tx_hash;

#[cfg(middle)]
#[no_mangle]
pub static AUTH_MIDDLE: Hash<TxEip7702> = <TxEip7702 as RlpEcdsaEncodableTx>::tx_hash;

#[cfg(right)]
#[no_mangle]
pub static AUTH_RIGHT: Hash<TxEip7702> = <TxEip7702 as RlpEcdsaEncodableTx>::tx_hash;

#[cfg(left)]
#[no_mangle]
pub static BLOB_CONTROL: Hash<alloy_consensus::TxEip4844> =
    <alloy_consensus::TxEip4844 as RlpEcdsaEncodableTx>::tx_hash;

#[cfg(middle)]
#[no_mangle]
pub static TRAIT_CONTROL: Hash<TxEip7702> =
    <TxEip7702 as alloy_consensus::transaction::TxHashable<Signature>>::tx_hash;

#[cfg(right)]
#[no_mangle]
pub static ACCESS_CONTROL: Hash<alloy_consensus::TxEip2930> =
    <alloy_consensus::TxEip2930 as RlpEcdsaEncodableTx>::tx_hash;

#[cfg(solo)]
#[no_mangle]
pub static AUTH_SOLO: Hash<TxEip7702> = <TxEip7702 as RlpEcdsaEncodableTx>::tx_hash;

macro_rules! blob {
    ($consumer:ident,$rlp:ident,$trait:ident) => {
        #[cfg($consumer)]
        #[no_mangle]
        pub static $rlp: Hash<alloy_consensus::TxEip4844> =
            <alloy_consensus::TxEip4844 as RlpEcdsaEncodableTx>::tx_hash;
        #[cfg($consumer)]
        #[no_mangle]
        pub static $trait: Hash<alloy_consensus::TxEip4844> =
            <alloy_consensus::TxEip4844 as alloy_consensus::transaction::TxHashable<Signature>>::tx_hash;
    };
}

blob!(first,BLOB_FIRST,TRAIT_FIRST);
blob!(second,BLOB_SECOND,TRAIT_SECOND);
