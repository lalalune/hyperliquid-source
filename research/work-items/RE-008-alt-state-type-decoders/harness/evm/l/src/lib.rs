#![allow(unsafe_code)]
#![allow(dead_code)]
//! EVM state of the #115 node as its MessagePack checkpoint decoders read it: block and transaction wire
//! records, the two block building contexts and the Core-to-EVM transfer queues.
use alt_evm_primitives::*;
#[cfg(not(feature = "wire-only"))]
pub mod state;
#[cfg(not(feature = "wire-only"))]
use std::collections::VecDeque;
use serde::{de, Deserialize as De, Deserialize, Deserializer};

#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct Header {
    pub parent_hash: B256,
    #[serde(rename = "sha3Uncles")] pub ommers_hash: B256,
    #[serde(rename = "miner")] pub beneficiary: Address,
    pub state_root: B256,
    pub transactions_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: Bloom,
    pub difficulty: U256,
    #[serde(with = "quantity")] pub number: u64,
    #[serde(with = "quantity")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub gas_used: u64,
    #[serde(with = "quantity")] pub timestamp: u64,
    pub extra_data: Bytes,
    pub mix_hash: B256,
    pub nonce: B64,
    #[serde(default, with = "quantity::opt")] pub base_fee_per_gas: Option<u64>,
    #[serde(default)] pub withdrawals_root: Option<B256>,
    #[serde(default, with = "quantity::opt")] pub blob_gas_used: Option<u64>,
    #[serde(default, with = "quantity::opt")] pub excess_blob_gas: Option<u64>,
    #[serde(default)] pub parent_beacon_block_root: Option<B256>,
    #[serde(default)] pub requests_hash: Option<B256>,
    #[serde(default)] pub block_access_list_hash: Option<B256>,
    #[serde(default, with = "quantity::opt")] pub slot_number: Option<u64>,
}
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct AccessListItem { pub address: Address, pub storage_keys: Vec<B256> }
#[derive(De, Default)]
pub struct AccessList(pub Vec<AccessListItem>);
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct Withdrawal {
    #[serde(with = "quantity")] pub index: u64,
    #[serde(with = "quantity")] pub validator_index: u64,
    pub address: Address,
    #[serde(with = "quantity")] pub amount: u64,
}
#[derive(De)]
pub struct Withdrawals(pub Vec<Withdrawal>);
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
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct TxEip4844Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub max_fee_per_gas: u128,
    #[serde(with = "quantity")] pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    #[serde(with = "quantity")] pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct TxEip7702Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub max_fee_per_gas: u128,
    #[serde(with = "quantity")] pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}
#[derive(De)] #[serde(rename_all = "camelCase")]
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    #[serde(with = "quantity")] pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
#[derive(De)]
pub enum TransactionWire { Legacy(TxLegacyWire), Eip2930(TxEip2930Wire), Eip1559(TxEip1559Wire), Eip4844(TxEip4844Wire), Eip7702(TxEip7702Wire) }
pub struct Signature { pub y_parity: bool, pub r: U256, pub s: U256 }
impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(De)] #[serde(rename_all = "camelCase")]
        struct SignatureRepr { r: U256, s: U256, y_parity: Option<U64>, #[serde(default)] v: Option<U64> }
        let s = SignatureRepr::deserialize(d)?;
        let y = match (s.y_parity.map(|x| x.0[0]), s.v.map(|x| x.0[0])) {
            (Some(y), _) => y == 1,
            (None, Some(v)) => match v { 0 | 27 => false, 1 | 28 => true, v if v >= 35 => (v - 35) % 2 != 0, _ => return Err(de::Error::custom("invalid v")) },
            (None, None) => return Err(de::Error::custom("missing `yParity` or `v`")),
        };
        Ok(Signature { y_parity: y, r: s.r, s: s.s })
    }
}
#[derive(De)]
pub struct TransactionSignedWire { pub signature: Signature, pub transaction: TransactionWire }
#[derive(De)]
pub struct BlockBodyWire { pub transactions: Vec<TransactionSignedWire>, pub ommers: Vec<Header>, pub withdrawals: Option<Withdrawals> }
#[derive(De)]
pub struct SealedHeaderWire { pub hash: B256, pub header: Header }
#[derive(De)]
pub struct SealedBlockWire { pub header: SealedHeaderWire, pub body: BlockBodyWire }

#[cfg(not(feature = "wire-only"))]
mod node;
#[cfg(not(feature = "wire-only"))]
pub use node::*;

#[inline(never)]
fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }
/// Wire records only.
fn wire_records(b: &[u8]) {
    let mut de = rmp_serde::Deserializer::from_read_ref(b);
    let _ = std::hint::black_box((&mut de).deserialize_seq(de::IgnoredAny));
    #[cfg(feature = "bytes-seq")]
    let _ = std::hint::black_box((&mut de).deserialize_seq(BytesVisitor));
    use_it::<SealedBlockWire>(b);
    use_it::<Option<SealedBlockWire>>(b);
    use_it::<Header>(b);
    use_it::<TransactionSignedWire>(b);
}
#[cfg(feature = "wire-only")]
pub fn exercise_all(b: &[u8]) { wire_records(b); }
#[cfg(not(feature = "wire-only"))]
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    state::exercise_all(b);
    wire_records(b);
    use_it::<VecDeque<L1ToEvmErc20Transfer>>(b);
    use_it::<Vec<L1ToEvmErc20Transfer>>(b);
    use_it::<BuildBlockContext>(b);
    state::walk::<U256, B256>(std::hint::black_box(Default::default()));
    use_it::<HyperEvm>(b);
    use_it::<EvmArchiveBlock>(b);
    use_it::<SystemTxWire>(b);
    use_it::<Vec<HyperEvm>>(b);
    use_it::<EvmState>(b);
    use_it::<Vec<EvmState>>(b);
    use_it::<(EvmState, EvmBlock)>(b);
    use_it::<Vec<SystemTxWire>>(b);
    use_it::<Vec<EvmArchiveBlock>>(b);
}
