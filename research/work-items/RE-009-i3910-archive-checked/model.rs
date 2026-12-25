//! Linux x86-64 node #115. EVM block admission shared with the archive decoder.
#![forbid(unsafe_code)]

use alloy_consensus::proofs::{
    calculate_ommers_root, calculate_transaction_root, calculate_withdrawals_root,
};
use alloy_consensus::{BlockBody, EMPTY_ROOT_HASH, Header};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::B256;
use node115_archive_block::{checked::SignedTransaction, wire::SealedBlockWire};
use once_cell::sync::OnceCell;

// The caller copies an aligned 112-byte error arm. Only tag 357 is returned here.
// The other arm supplies the observed layout. Its fields have no inferred meaning.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]) = 0,
    EvmBlockHashMismatch = 357,
}

pub struct SealedHeader {
    pub value: Header,
    pub hash: OnceCell<B256>,
}

pub struct SealedBlock {
    pub header: SealedHeader,
    pub body: BlockBody<SignedTransaction>,
}

impl SealedHeader {
    #[inline]
    pub fn hash(&self) -> B256 {
        *self.hash.get_or_init(|| self.value.hash_slow())
    }
}

// Keep the externally visible conversion and the three slice helpers out of line.
// Only admit's code is submitted for comparison.
#[inline(never)]
pub fn assemble(wire: SealedBlockWire) -> SealedBlock {
    let header = SealedHeader {
        value: wire.header.header,
        hash: OnceCell::with_value(wire.header.hash),
    };
    let body = BlockBody {
        transactions: wire.body.transactions.into_iter().map(Into::into).collect(),
        ommers: wire.body.ommers,
        withdrawals: wire.body.withdrawals,
    };
    SealedBlock { header, body }
}

#[inline(never)]
fn ommers_root(rows: &[Header]) -> B256 {
    calculate_ommers_root(rows)
}

#[inline(never)]
fn tx_root(rows: &[SignedTransaction]) -> B256 {
    calculate_transaction_root(rows)
}

#[inline(never)]
fn withdrawals_root(rows: &[Withdrawal]) -> B256 {
    calculate_withdrawals_root(rows)
}

struct Roots {
    ommers: B256,
    transactions: B256,
    withdrawals: Option<B256>,
}

#[inline]
fn roots(body: &BlockBody<SignedTransaction>) -> Roots {
    let ommers = ommers_root(&body.ommers);
    let transactions = tx_root(&body.transactions);
    let withdrawals = body.withdrawals.as_ref().map(|w| withdrawals_root(w));
    Roots {
        ommers,
        transactions,
        withdrawals,
    }
}

#[inline(never)]
pub fn admit(wire: SealedBlockWire) -> Result<SealedBlock, Error> {
    let block = assemble(wire);
    let header = &block.header.value;
    let body = &block.body;
    if block.header.hash() != header.hash_slow() {
        return Err(Error::EvmBlockHashMismatch);
    }

    let Roots {
        ommers,
        transactions,
        withdrawals,
    } = roots(body);
    let state = if header.number == 0 {
        EMPTY_ROOT_HASH
    } else {
        B256::ZERO
    };
    if header.state_root != state
        || !body.ommers.is_empty()
        || header.ommers_hash != ommers
        || header.transactions_root != transactions
        || {
            // Genesis forces Some(empty) even when the body has no withdrawals.
            let expected = if header.number == 0 {
                Some(EMPTY_ROOT_HASH)
            } else {
                withdrawals
            };
            // The absent header arm at 0x41d6056 checks only expected presence.
            if header.withdrawals_root.is_none() {
                expected.is_some()
            } else {
                header.withdrawals_root != expected
            }
        }
    {
        return Err(Error::EvmBlockHashMismatch);
    }
    Ok(block)
}
