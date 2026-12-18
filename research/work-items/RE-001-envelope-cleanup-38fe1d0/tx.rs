use alloy_consensus::{EthereumTxEnvelope, TxEip4844};

type Row = (u128, EthereumTxEnvelope<TxEip4844>);
const _: () = {
    assert!(size_of::<Row>() == 352);
    assert!(std::mem::offset_of!(Row, 1) == 16);
};
#[unsafe(no_mangle)]
pub static PAIR: unsafe fn(*mut Row) = std::ptr::drop_in_place;
