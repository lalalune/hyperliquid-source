//! Layout witnesses for external error conversion and receipt assembly.
//! These helper bodies stay outside the measured functions.
#![forbid(unsafe_code)]
#![allow(dead_code)]
pub use alloy_consensus::{
    transaction::TransactionMeta, BlockBody, EthereumTxEnvelope, Header, TxEip4844,
};
pub use alloy_primitives::{Log, B256};
pub use alloy_rpc_types_eth::TransactionReceipt as Reply;
pub use jsonrpsee_types::ErrorObjectOwned as Error;
pub type Tx = EthereumTxEnvelope<TxEip4844>;
use std::hint::black_box;
#[repr(C)]
pub struct ReaderFailure {
    pub kind: u64,
    pub detail: [u64; 3],
}
macro_rules! store_error {
    ($($label:ident),*)=>{
        #[repr(align(16))]
        pub enum StoreError { Payload([u8;80]), Text(String), $($label,)* Read(ReaderFailure) }
    };
}
store_error!(
    E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20,
    E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32, E33, E34, E35, E36, E37, E38
);
impl From<ReaderFailure> for StoreError {
    #[inline(always)]
    fn from(e: ReaderFailure) -> Self {
        Self::Read(e)
    }
}
impl From<StoreError> for Error {
    #[inline(always)]
    fn from(e: StoreError) -> Self {
        convert(e)
    }
}
#[inline(never)]
pub fn convert(e: StoreError) -> Error {
    black_box(e);
    if black_box(false) {
        panic!()
    }
    black_box(Error::owned(-32603, "", None::<u8>))
}
#[derive(Clone)]
pub struct Row {
    pub logs: Vec<Log>,
    pub gas: u64,
    pub status: bool,
    pub kind: u8,
}
#[inline(never)]
pub fn assemble(t: &Tx, meta: TransactionMeta, row: Row, all: &[Row]) -> Result<Reply, Error> {
    black_box((t, meta, &row, all));
    if black_box(false) {
        panic!()
    }
    black_box(Err(Error::owned(-32603, "", None::<u8>)))
}
