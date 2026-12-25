//! Clean-room model of the node #115 system transaction builder at 0x232dff0. MIT.
#![forbid(unsafe_code)]
use alloy_consensus::{
    transaction::{Recovered, TransactionInfo},
    Header, Transaction as _, TxEnvelope,
};
use alloy_primitives::{Address, Bytes, Log, Signature, B256, U256};
use alloy_rpc_types_eth::Transaction;
use std::{hint::black_box, mem::offset_of, panic::Location, sync::Arc};
use wire::{envelope, SystemTx, TransactionSigned, TransactionSignedWire};

pub struct SealedHeader {
    pub header: Header,
    pub hash: once_cell::sync::OnceCell<B256>,
}

impl SealedHeader {
    #[inline]
    fn hash(&self) -> B256 {
        *self.hash.get_or_init(|| self.header.hash_slow())
    }
}

pub struct Body {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Vec<[u64; 6]>>,
}

#[repr(C)]
pub struct Block {
    pub header: SealedHeader,
    pub body: Body,
}

/// Stand-in for the shared state: opaque contents, then the lock identity at +0x130.
#[repr(C)]
pub struct Shared {
    pub inner: [u64; 38],
    pub lock: LockId,
}

#[repr(C)]
pub struct LockId(pub [u64; 4]);

#[repr(u64)]
pub enum Site {
    Named(&'static str) = 0,
    Other(u64),
}

const _: () = {
    assert!(size_of::<Header>() == 0x300);
    assert!(offset_of!(Block, body) == 0x330);
    assert!(size_of::<Block>() == 0x378);
    assert!(offset_of!(Shared, lock) == 0x130);
    assert!(size_of::<SystemTx>() == 0x120);
    assert!(offset_of!(SystemTx, receipt) == 0xe0 && offset_of!(SystemTx, from) == 0x108);
    assert!(size_of::<TransactionSigned>() == 0x150);
    assert!(offset_of!(TransactionSignedWire, signature) == 0xe0);
    assert!(size_of::<Transaction>() == 0x230 && size_of::<TransactionInfo>() == 0x88);
};

impl LockId {
    /// Stand-in for the profiled lock scope 0x29ba3d0. Like the original it can unwind.
    #[inline(never)]
    #[track_caller]
    fn scope<R: Default>(&self, read: impl FnOnce() -> R, flag: bool) -> R {
        if black_box(false) {
            panic!()
        }
        black_box(self);
        if black_box(flag) {
            black_box(Location::caller());
            return R::default();
        }
        read()
    }
}

/// Stand-in for the token lookup 0x2a35640. It echoes the contract address.
#[inline(never)]
fn token_sender(inner: &[u64; 38], to: &Address, site: &Site) -> Address {
    black_box((inner, site));
    black_box(*to)
}

#[inline]
#[track_caller]
fn system_sender(shared: &Shared, to: Address, input: &Bytes, flag: bool) -> Address {
    if input.is_empty() {
        return Address::repeat_byte(0x22);
    }
    let site = Site::Named("system_txs_by_block");
    shared.lock.scope(|| token_sender(&shared.inner, &to, &site), flag)
}

#[inline(never)]
pub fn build(block: Block, txs: Vec<SystemTx>, shared: &Arc<Shared>) -> Vec<Transaction> {
    let block_hash = block.header.hash();
    let block_number = block.header.header.number;
    let mut out = Vec::new();
    for (index, SystemTx { tx, from, .. }) in txs.into_iter().enumerate() {
        let signature = Signature::new(U256::ZERO, U256::ZERO, false);
        let tx: TransactionSigned = TransactionSignedWire { signature, transaction: tx }.into();
        let from = match (tx.to(), from) {
            (Some(to), None) => system_sender(shared, to, tx.input(), false),
            (_, Some(from)) => from,
            (None, None) => Address::ZERO,
        };
        let info = TransactionInfo {
            hash: Some(*tx.tx_hash()),
            index: Some(index as u64),
            block_hash: Some(block_hash),
            block_number: Some(block_number),
            base_fee: None,
            block_timestamp: None,
        };
        let signed = Recovered::new_unchecked(tx, from);
        out.push(Transaction::from_transaction(envelope(signed), info));
    }
    out
}

/// The node has other users of these functions. Taking their addresses keeps them out of line.
pub fn keep() {
    black_box(std::ptr::drop_in_place::<Vec<Log>> as *const ());
    black_box(Transaction::<TxEnvelope>::from_transaction as *const ());
    black_box(TransactionSigned::tx_hash as *const ());
    black_box(wire::push as *const ());
    black_box(build as fn(Block, Vec<SystemTx>, &Arc<Shared>) -> Vec<Transaction>);
    if let Some(shared) = black_box(None::<Arc<Shared>>) {
        let (to, input) = black_box((Address::ZERO, Bytes::new()));
        black_box(system_sender(&shared, to, &input, black_box(true)));
    }
}

#[cfg(test)]
mod tests;
