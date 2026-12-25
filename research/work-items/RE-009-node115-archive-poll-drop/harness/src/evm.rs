//! Layout model of the Ethereum block and transaction records of an archive row. After the packets
//! RE-011-evm-tx-collect-1768fe0 and RE-011-node115-evm-block-node-176cc20 of this repository.
use bytes::Bytes;
use once_cell::sync::OnceCell;

pub type Address = [u8; 20];
pub type U256 = [u64; 4];
pub type B256 = [u8; 32];

#[repr(C)]
pub struct Header {
    pub first: Option<u64>,
    pub words: [u64; 6],
    pub extra_data: Bytes,
    pub rest: [u64; 84],
}
pub struct CachedHeader {
    pub header: Header,
    pub hash: OnceCell<B256>,
}
#[derive(Clone, Copy)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Address,
    pub amount: u64,
}
pub enum TxKind {
    Create,
    Call(Address),
}
pub struct AccessListItem {
    pub address: Address,
    pub storage_keys: Vec<B256>,
}
pub type AccessList = Vec<AccessListItem>;
pub struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
pub struct Legacy {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}
pub struct Eip2930 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
pub struct Eip1559 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
pub struct Eip4844 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}
pub struct Eip7702 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<Authorization>,
    pub input: Bytes,
}
pub enum Transaction {
    Legacy(Legacy),
    Eip2930(Eip2930),
    Eip1559(Eip1559),
    Eip4844(Eip4844),
    Eip7702(Eip7702),
}
pub struct Signature {
    pub y_parity: bool,
    pub r: U256,
    pub s: U256,
}
pub struct TransactionSigned {
    pub hash: OnceCell<B256>,
    pub signature: Signature,
    pub transaction: Transaction,
}
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Vec<Withdrawal>>,
}
#[repr(C)]
pub struct EvmBlock {
    pub header: CachedHeader,
    pub body: BlockBody,
}
