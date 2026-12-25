//! Layout model of the archive row and of the reader's error. After RE-011-evm-archive-row-drop-230e6e0 and
//! src/node115-db/archive-block/async_reader.rs of this repository.
use crate::evm::{Address, EvmBlock, Transaction, B256};
use bytes::Bytes;
use std::collections::{BTreeMap, VecDeque};

pub struct Log {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}
pub struct Receipt {
    pub ty: u8,
    pub success: bool,
    pub gas: u64,
    pub logs: Vec<Log>,
}
pub struct SystemTx {
    pub tx: Transaction,
    pub receipt: Option<Receipt>,
    pub from: Option<Address>,
}
pub struct Input {
    pub payload: Bytes,
    pub gas_limit: u64,
}
pub enum Output {
    Ok { gas_used: u64, bytes: Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub type Inner = Map<Input, Output>;
pub type Calls = Map<Address, Inner>;
#[repr(C)]
pub struct BlockAndReceipts {
    pub block: EvmBlock,
    pub receipts: Vec<Receipt>,
    pub system_txs: Vec<SystemTx>,
    pub calls: Calls,
    pub highest: Option<Address>,
}
pub enum ReaderError {
    InvalidHeight(u64),
    DailyLimit(u64),
    Join(anyhow::Error),
    RocksDb(String),
    Decode(String),
}
const _: () = {
    assert!(size_of::<BlockAndReceipts>() == 0x3e0);
    assert!(std::mem::offset_of!(EvmBlock, body) == 0x330);
    assert!(std::mem::offset_of!(BlockAndReceipts, receipts) == 0x378);
    assert!(std::mem::offset_of!(BlockAndReceipts, system_txs) == 0x390);
    assert!(std::mem::offset_of!(BlockAndReceipts, calls) == 0x3a8);
    assert!(size_of::<Receipt>() == 40);
    assert!(size_of::<SystemTx>() == 288);
    assert!(size_of::<(Address, Inner)>() == 56);
    assert!(size_of::<std::task::Poll<Result<Result<BlockAndReceipts, ReaderError>, tokio::task::JoinError>>>() == 0x3e0);
};
