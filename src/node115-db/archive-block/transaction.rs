//! Payload dispatch table at 0x5e9648. Quantities use fixed-width binary
//! encoding in the archive. The raw transaction has no signature field.

use alloy_eips::{eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxLegacyWire {
    // 0x5b5ea8e counts six fields when chainId is absent, seven when present.
    #[serde(
        default,
        with = "alloy_serde::quantity::opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub chain_id: Option<u64>,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub gas_price: u128,
    #[serde(with = "alloy_serde::quantity", rename = "gas", alias = "gasLimit")]
    pub gas_limit: u64,
    #[serde(default)]
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxEip2930Wire {
    #[serde(with = "alloy_serde::quantity")]
    pub chain_id: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub gas_price: u128,
    #[serde(with = "alloy_serde::quantity", rename = "gas", alias = "gasLimit")]
    pub gas_limit: u64,
    #[serde(default)]
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxEip1559Wire {
    #[serde(with = "alloy_serde::quantity")]
    pub chain_id: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    #[serde(with = "alloy_serde::quantity", rename = "gas", alias = "gasLimit")]
    pub gas_limit: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub max_fee_per_gas: u128,
    #[serde(with = "alloy_serde::quantity")]
    pub max_priority_fee_per_gas: u128,
    #[serde(default)]
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxEip4844Wire {
    #[serde(with = "alloy_serde::quantity")]
    pub chain_id: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    #[serde(with = "alloy_serde::quantity", rename = "gas", alias = "gasLimit")]
    pub gas_limit: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub max_fee_per_gas: u128,
    #[serde(with = "alloy_serde::quantity")]
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    #[serde(with = "alloy_serde::quantity")]
    pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxEip7702Wire {
    #[serde(with = "alloy_serde::quantity")]
    pub chain_id: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    #[serde(with = "alloy_serde::quantity", rename = "gas", alias = "gasLimit")]
    pub gas_limit: u64,
    #[serde(with = "alloy_serde::quantity")]
    pub max_fee_per_gas: u128,
    #[serde(with = "alloy_serde::quantity")]
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}

/// The list writer at 0x52818e0 advances by 128 bytes. Keep its six-field
/// record until conversion to a signed transaction. At 0x5b646fb the
/// writer uses an integer for yParity, whereas Alloy uses a binary byte
/// and its flattened record cannot read the six-element sequence.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

impl From<SignedAuthorizationWire> for SignedAuthorization {
    fn from(auth: SignedAuthorizationWire) -> Self {
        let inner = alloy_eips::eip7702::Authorization {
            chain_id: auth.chain_id,
            address: auth.address,
            nonce: auth.nonce,
        };
        Self::new_unchecked(inner, auth.y_parity, auth.r, auth.s)
    }
}

impl From<&SignedAuthorization> for SignedAuthorizationWire {
    fn from(auth: &SignedAuthorization) -> Self {
        Self {
            chain_id: auth.inner().chain_id,
            address: auth.inner().address,
            nonce: auth.inner().nonce,
            y_parity: auth.y_parity(),
            r: auth.r(),
            s: auth.s(),
        }
    }
}
