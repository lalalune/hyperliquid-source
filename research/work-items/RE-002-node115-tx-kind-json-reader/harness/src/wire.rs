//! The three EVM transaction records whose `to` field is an optional address: a missing or null address creates a contract.
use alt_evm_primitives::*;
use serde::{Deserialize as De, Deserialize, Deserializer};

#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct AccessListItem { pub address: Address, pub storage_keys: Vec<B256> }
#[derive(De, Default)]
pub struct AccessList(pub Vec<AccessListItem>);
pub enum TxKind { Create, Call(Address) }
impl Default for TxKind { fn default() -> Self { TxKind::Create } }
impl<'de> Deserialize<'de> for TxKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match Option::<Address>::deserialize(d)? { Some(a) => TxKind::Call(a), None => TxKind::Create })
    }
}
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct TxLegacyWire {
    #[serde(default, with = "quantity::opt")] pub chain_id: Option<u64>,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity")] pub gas_price: u128,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(default)] pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct TxEip2930Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity")] pub gas_price: u128,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(default)] pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct TxEip1559Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub max_fee_per_gas: u128,
    #[serde(with = "quantity")] pub max_priority_fee_per_gas: u128,
    #[serde(default)] pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
