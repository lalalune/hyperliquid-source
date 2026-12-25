//! Linux x86-64 node #115. Checked conversion used in the linked decoder comparison.
#![forbid(unsafe_code)]

use alloy_consensus::proofs::{
    calculate_ommers_root, calculate_transaction_root, calculate_withdrawals_root,
};
use alloy_consensus::{BlockBody, EMPTY_ROOT_HASH, Header};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::B256;
use node115_archive_block::{checked::SignedTransaction, wire::SealedBlockWire};
use once_cell::sync::OnceCell;

// This path produces only tag 357. The other variants constrain error layout and drop code.
include!("tags.rs");

impl std::fmt::Display for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::E357 => f.write_str("EVM block hash mismatch"),
            _ => Err(std::fmt::Error),
        }
    }
}
const _: () = assert!(std::mem::size_of::<Error>() == 112);
const _: () = assert!(std::mem::align_of::<Error>() == 16);
pub struct SealedHeader {
    pub value: Header,
    pub hash: OnceCell<B256>,
}

#[derive(serde::Deserialize)]
#[serde(try_from = "node115_archive_block::EvmBlockWire<SealedBlockWire>")]
pub struct SealedBlock {
    pub header: SealedHeader,
    pub body: BlockBody<SignedTransaction>,
}

impl SealedHeader {
    #[inline]
    pub fn hash(&self) -> B256 {
        *self.hash.get_or_init(|| header_hash(&self.value))
    }
}

// Preserve the observed out-of-line assembly and root computations.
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

impl TryFrom<node115_archive_block::EvmBlockWire<SealedBlockWire>> for SealedBlock {
    type Error = Error;
    #[inline(never)]
    fn try_from(
        value: node115_archive_block::EvmBlockWire<SealedBlockWire>,
    ) -> Result<SealedBlock, Error> {
        let node115_archive_block::EvmBlockWire::Reth115(wire) = value;
        let block = assemble(wire);
        let header = &block.header.value;
        let body = &block.body;
        if block.header.hash() != header_hash(header) {
            return Err(Error::E357);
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
            return Err(Error::E357);
        }
        Ok(block)
    }
}

#[inline(never)]
pub fn header_hash(header: &Header) -> B256 {
    header.hash_slow()
}
