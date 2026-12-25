//! Archive admission at #115 0x41d5d90, reached from both MessagePack arms.
//! This checks the archived header and body. It does not execute transactions,
//! rederive receipts or establish that the block belongs to a canonical chain.
use crate::{
    EvmArchiveBlock,
    transaction::TransactionWire,
    wire::{
        ReadPrecompileCalls, ReceiptWire, SealedBlockWire, SystemTxWire, TransactionSignedWire,
    },
};
use alloy_consensus::{
    BlockBody, EMPTY_ROOT_HASH, EthereumTxEnvelope, Header, Signed, TxEip1559, TxEip2930,
    TxEip4844, TxEip7702, TxLegacy,
    proofs::{calculate_ommers_root, calculate_transaction_root, calculate_withdrawals_root},
};
use alloy_primitives::{Address, B256};
use once_cell::sync::OnceCell;
use serde::Deserialize;

pub type SignedTransaction = EthereumTxEnvelope<TxEip4844>;
pub type CheckedArchiveRow =
    EvmArchiveBlock<CheckedBlock, ReceiptWire, SystemTxWire, ReadPrecompileCalls, Address>;

/// The supplied hash initializes the cache before the independent header hash
/// comparison. Keep the checked header and body immutable through this API.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "SealedBlockWire")]
pub struct CheckedBlock {
    sealed: CheckedHeader,
    body: BlockBody<SignedTransaction>,
}

// The cache belongs to the header. 0x176cd4c writes the supplied hash
// at +0x309 and 0x176cd79 places the body after both at +0x330.
#[derive(Debug, PartialEq, Eq)]
struct CheckedHeader {
    header: Header,
    hash: OnceCell<B256>,
}

impl CheckedBlock {
    pub fn header(&self) -> &Header {
        &self.sealed.header
    }

    pub fn hash(&self) -> B256 {
        *self.sealed.hash.get_or_init(|| self.header().hash_slow())
    }

    pub fn body(&self) -> &BlockBody<SignedTransaction> {
        &self.body
    }
}

// The archived signed pairs at 0x176efd0 carry no transaction hash.
// #115 0x176d6c0 computes it before returning each signed envelope.
// From<Signed<T>> materializes the hash through into_parts and caches it.
// Represent the blob variant without a sidecar, as on the 0x3ef37d0 path.
impl From<TransactionSignedWire> for SignedTransaction {
    fn from(value: TransactionSignedWire) -> Self {
        macro_rules! convert {
            ($tx:ident, $ty:ident, $($field:ident),* $(; $extra:ident = $expr:expr)?) => {
                Signed::new_unhashed($ty {
                    chain_id: $tx.chain_id,
                    nonce: $tx.nonce,
                    gas_limit: $tx.gas_limit,
                    to: $tx.to,
                    value: $tx.value,
                    input: $tx.input,
                    $($field: $tx.$field,)*
                    $($extra: $expr,)?
                }, value.signature).into()
            };
        }
        match value.transaction {
            TransactionWire::Legacy(t) => convert!(t, TxLegacy, gas_price),
            TransactionWire::Eip2930(t) => convert!(t, TxEip2930, gas_price, access_list),
            TransactionWire::Eip1559(t) => convert!(
                t,
                TxEip1559,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                access_list
            ),
            TransactionWire::Eip4844(t) => convert!(
                t,
                TxEip4844,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                access_list,
                blob_versioned_hashes,
                max_fee_per_blob_gas
            ),
            TransactionWire::Eip7702(t) => convert!(
                t,
                TxEip7702,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                access_list;
                authorization_list = t.authorization_list.into_iter().map(Into::into).collect()
            ),
        }
    }
}

// 0x176cc20 converts the signed pairs and seeds the supplied hash.
// This temporary stays private until 0x41d5d90 has checked it.
#[inline(never)]
fn assemble(value: SealedBlockWire) -> CheckedBlock {
    CheckedBlock {
        sealed: CheckedHeader {
            header: value.header.header,
            hash: OnceCell::with_value(value.header.hash),
        },
        body: BlockBody {
            transactions: value
                .body
                .transactions
                .into_iter()
                .map(Into::into)
                .collect(),
            ommers: value.body.ommers,
            withdrawals: value.body.withdrawals,
        },
    }
}

impl TryFrom<SealedBlockWire> for CheckedBlock {
    type Error = &'static str;

    #[inline(never)]
    fn try_from(value: SealedBlockWire) -> Result<Self, Self::Error> {
        let block = assemble(value);
        let header = block.header();
        let body = &block.body;
        // #115 0x41d5f85 writes error discriminant 0x165 (357), which Display
        // at 0x46ef710 (0x46f12b7, .rodata 0x7ddeb9) formats as "EVM block hash mismatch".
        const INVALID: &str = "EVM block hash mismatch";
        if header.hash_slow() != block.hash() {
            return Err(INVALID);
        }
        let ommers = calculate_ommers_root(&body.ommers);
        let transactions = calculate_transaction_root(&body.transactions);
        let withdrawals = body
            .withdrawals
            .as_ref()
            .map(|w| calculate_withdrawals_root(w));
        // 0x41d5ec0 and 0x41d5fd9 use header.number, independent of the DB key.
        let (state, withdrawals) = if header.number == 0 {
            (EMPTY_ROOT_HASH, Some(EMPTY_ROOT_HASH))
        } else {
            (B256::ZERO, withdrawals)
        };
        if header.state_root != state
            || !body.ommers.is_empty()
            || header.ommers_hash != ommers
            || header.transactions_root != transactions
            || header.withdrawals_root != withdrawals
        {
            return Err(INVALID);
        }
        Ok(block)
    }
}

#[test]
fn supplied_hash_is_inside_the_checked_header() {
    // #115 0x176cd45..0x176cd53 writes the 32 bytes at +0x309.
    let sealed = CheckedHeader {
        header: Header::default(),
        hash: OnceCell::with_value(B256::repeat_byte(0x63)),
    };
    let cached = sealed.hash.get().expect("initialized from the wire");
    assert_eq!(std::mem::offset_of!(CheckedHeader, hash), 0x300);
    assert_eq!(
        std::ptr::from_ref(cached).addr() - std::ptr::from_ref(&sealed).addr(),
        0x309
    );
    assert_eq!(*cached, B256::repeat_byte(0x63));
}
