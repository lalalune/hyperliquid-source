//! Linux x86-64 node #115. EVM block admission shared with the archive decoder.
#![forbid(unsafe_code)]

use alloy_consensus::proofs::{
    calculate_ommers_root, calculate_transaction_root, ordered_trie_root,
};
use alloy_consensus::{BlockBody, EMPTY_ROOT_HASH, Header};
use alloy_eips::eip4895::{Withdrawal, Withdrawals};
use alloy_primitives::B256;
use node115_archive_block::{
    checked::SignedTransaction,
    wire::{BlockBodyWire, SealedBlockWire, SealedHeaderWire},
};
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
        *self.hash.get_or_init(|| header_hash(&self.value))
    }
}

// The two by-value boundaries test the unwinding scopes seen by the
// independent wire conversion probe at 0x176cc20.
impl SealedHeader {
    fn new(value: Header, hash: B256) -> Self {
        Self {
            value,
            hash: OnceCell::with_value(hash),
        }
    }
    fn reseal(self) -> Self {
        let hash = self.hash();
        Self::new(self.value, hash)
    }
}

impl SealedBlock {
    fn from_sealed_parts(header: SealedHeader, body: BlockBody<SignedTransaction>) -> Self {
        Self {
            header: header.reseal(),
            body,
        }
    }
}

#[inline(never)]
pub fn assemble(wire: SealedBlockWire) -> SealedBlock {
    let SealedBlockWire {
        header: SealedHeaderWire { hash, header },
        body:
            BlockBodyWire {
                transactions,
                ommers,
                withdrawals,
            },
    } = wire;
    let body = BlockBody {
        transactions: transactions.into_iter().map(Into::into).collect(),
        ommers,
        withdrawals,
    };
    SealedBlock::from_sealed_parts(SealedHeader::new(header, hash), body)
}

struct Roots {
    ommers: B256,
    transactions: B256,
    withdrawals: Option<B256>,
}

#[inline]
fn roots(body: &BlockBody<SignedTransaction>) -> Roots {
    let ommers = calculate_ommers_root(&body.ommers);
    let transactions = calculate_transaction_root(&body.transactions);
    let withdrawals = body
        .withdrawals
        .as_ref()
        .map(|w| alloy_consensus::proofs::calculate_withdrawals_root(w));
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
    if block.header.hash() != header_hash(header) {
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

// Keep separate users of these functions, as in the other three checked
// callers. No addresses from the node are inputs to the Rust probe.
#[inline(never)]
pub fn retain() {
    use alloy_eips::eip2718::Encodable2718;
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(<SignedTransaction as Encodable2718>::encode_2718 as *const ());
    black_box(admit as *const ());
    black_box(assemble as *const ());
    #[cfg(wide)]
    black_box(Header::hash_slow as *const ());

    black_box(calculate_ommers_root::<Header> as *const ());
    black_box(calculate_transaction_root::<SignedTransaction> as *const ());
    black_box(ordered_trie_root::<Withdrawal> as *const ());
    black_box(drop_in_place::<SealedBlock> as *const ());
    black_box(drop_in_place::<BlockBody<SignedTransaction>> as *const ());
    black_box(drop_in_place::<alloy_consensus::TxEip4844> as *const ());
    black_box(drop_in_place::<alloy_consensus::TxEip7702> as *const ());
    black_box(drop_in_place::<SignedTransaction> as *const ());
    black_box(drop_in_place::<Vec<Header>> as *const ());
    black_box(drop_in_place::<Option<Withdrawals>> as *const ());
}

// The same RLP and Keccak primitives as Header::hash_slow. The explicit
// boundary supplies the observed standalone recomputation call.
#[inline(never)]
pub fn header_hash(header: &Header) -> B256 {
    use alloy_rlp::Encodable;
    let mut data = Vec::new();
    header.encode(&mut data);
    alloy_primitives::keccak256(&data)
}
