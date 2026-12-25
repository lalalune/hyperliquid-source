//! node #115 0x176d6c0 model: From<TransactionSignedWire> for the alloy-consensus 2.1.1 envelope.
use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{Address, Bytes, ChainId, Signature, U256};
use std::hint::black_box;

pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

impl From<SignedAuthorizationWire> for SignedAuthorization {
    fn from(a: SignedAuthorizationWire) -> Self {
        SignedAuthorization::new_unchecked(
            Authorization { chain_id: a.chain_id, address: a.address, nonce: a.nonce },
            a.y_parity,
            a.r,
            a.s,
        )
    }
}

pub struct TxEip7702Wire {
    pub chain_id: ChainId,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}

impl From<TxEip7702Wire> for TxEip7702 {
    #[inline]
    fn from(t: TxEip7702Wire) -> Self {
        TxEip7702 {
            chain_id: t.chain_id,
            nonce: t.nonce,
            gas_limit: t.gas_limit,
            max_fee_per_gas: t.max_fee_per_gas,
            max_priority_fee_per_gas: t.max_priority_fee_per_gas,
            to: t.to,
            value: t.value,
            access_list: t.access_list,
            authorization_list: t.authorization_list.into_iter().map(Into::into).collect(),
            input: t.input,
        }
    }
}

macro_rules! wire {
    ($node:ident, $wire:ident, $($field:ident: $ty:ty),+ $(,)?) => {
        pub struct $wire { $(pub $field: $ty),+ }
        impl From<$wire> for $node {
            #[inline]
            fn from(tx: $wire) -> Self {
                Self { $($field: tx.$field),+ }
            }
        }
    };
}
use alloy_primitives::{B256, TxKind};
wire!(TxLegacy, TxLegacyWire, chain_id: Option<ChainId>, nonce: u64, gas_price: u128, gas_limit: u64, to: TxKind, value: U256, input: Bytes);
wire!(TxEip2930, TxEip2930Wire, chain_id: ChainId, nonce: u64, gas_price: u128, gas_limit: u64, to: TxKind, value: U256, access_list: AccessList, input: Bytes);
wire!(TxEip1559, TxEip1559Wire, chain_id: ChainId, nonce: u64, gas_limit: u64, max_fee_per_gas: u128, max_priority_fee_per_gas: u128, to: TxKind, value: U256, access_list: AccessList, input: Bytes);
wire!(TxEip4844, TxEip4844Wire, chain_id: ChainId, nonce: u64, gas_limit: u64, max_fee_per_gas: u128, max_priority_fee_per_gas: u128, to: Address, value: U256, access_list: AccessList, blob_versioned_hashes: Vec<B256>, max_fee_per_blob_gas: u128, input: Bytes);

pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}

pub struct TransactionSignedWire {
    pub signature: Signature,
    pub transaction: TransactionWire,
}

pub type TransactionSigned = alloy_consensus::EthereumTxEnvelope<TxEip4844>;

impl From<TransactionSignedWire> for TransactionSigned {
    fn from(w: TransactionSignedWire) -> Self {
        let TransactionSignedWire { signature, transaction } = w;
        match transaction {
            TransactionWire::Legacy(tx) => Signed::new_unhashed(TxLegacy::from(tx), signature).into(),
            TransactionWire::Eip2930(tx) => Signed::new_unhashed(TxEip2930::from(tx), signature).into(),
            TransactionWire::Eip1559(tx) => Signed::new_unhashed(TxEip1559::from(tx), signature).into(),
            TransactionWire::Eip4844(tx) => Signed::new_unhashed(TxEip4844::from(tx), signature).into(),
            TransactionWire::Eip7702(tx) => Signed::new_unhashed(TxEip7702::from(tx), signature).into(),
        }
    }
}

pub fn collect(v: Vec<TransactionSignedWire>) -> Vec<TransactionSigned> {
    v.into_iter().map(Into::into).collect()
}

pub fn run() {
    let v: Vec<TransactionSignedWire> = black_box(Vec::new());
    let f: fn(Vec<TransactionSignedWire>) -> Vec<TransactionSigned> = collect;
    let out = black_box(f)(v);
    println!("{}", black_box(&out).len());
    let mut x: Vec<u64> = Vec::new();
    x.reserve(black_box(10usize));
    x.extend_from_slice(black_box(&[1u64, 2][..]));
    black_box(&x);
}
