//! Root module of the vendored alloy-consensus 2.1.1 (MIT OR Apache-2.0). Every module is read from the vendored
//! copy except `signed`, which has the fallback decoder of node #115.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "arbitrary")]
use rand as _;

use once_cell as _;

pub use alloy_trie::TrieAccount;

/// Represents an TrieAccount in the account trie
#[deprecated(since = "0.7.3", note = "use TrieAccount instead")]
pub type Account = TrieAccount;

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/block/mod.rs"]
mod block;
pub use block::{Block, BlockBody, BlockHeader, EthBlock, Header, HeaderInfo, HeaderRoots};

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/indexed.rs"]
mod indexed;
pub use indexed::Indexed;

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/constants.rs"]
pub mod constants;
pub use constants::{EMPTY_OMMER_ROOT_HASH, EMPTY_ROOT_HASH};

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/receipt/mod.rs"]
mod receipt;
pub use receipt::{
    Eip2718DecodableReceipt, Eip2718EncodableReceipt, Eip658Value, EthereumReceipt, Receipt,
    ReceiptEnvelope, ReceiptWithBloom, Receipts, RlpDecodableReceipt, RlpEncodableReceipt,
    TxReceipt, TxTy,
};

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/size.rs"]
pub mod size;
pub use size::InMemorySize;

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/conditional.rs"]
pub mod conditional;
#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/proofs.rs"]
pub mod proofs;

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/transaction/mod.rs"]
pub mod transaction;
#[cfg(feature = "kzg")]
pub use transaction::BlobTransactionValidationError;
pub use transaction::{
    EthereumTxEnvelope, EthereumTypedTransaction, SignableTransaction, Transaction,
    TransactionEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant, TxEip4844WithSidecar,
    TxEip7702, TxEnvelope, TxLegacy, TxType, TypedTransaction,
};

pub use alloy_eips::{
    eip4844::{
        builder::{SidecarBuilder, SidecarCoder, SimpleCoder},
        utils, Blob, BlobTransactionSidecar, Bytes48,
    },
    eip7594::{BlobTransactionSidecarEip7594, BlobTransactionSidecarVariant},
    Typed2718,
};

#[cfg(feature = "kzg")]
pub use alloy_eips::eip4844::env_settings::EnvKzgSettings;

pub use alloy_primitives::{Sealable, Sealed};

mod signed;
pub use signed::Signed;

pub use alloy_tx_macros::TransactionEnvelope;

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/crypto.rs"]
pub mod crypto;
#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/error.rs"]
pub mod error;

#[path = "../../../../../../src/node115-db/vendor/alloy-consensus-2.1.1/src/extended.rs"]
pub mod extended;
pub use extended::Extended;

/// Bincode-compatible serde implementations for consensus types.
///
/// `bincode` crate doesn't work well with optionally serializable serde fields, but some of the
/// consensus types require optional serialization for RPC compatibility. This module makes so that
/// all fields are serialized.
///
/// Read more: <https://github.com/bincode-org/bincode/issues/326>
#[cfg(all(feature = "serde", feature = "serde-bincode-compat"))]
pub mod serde_bincode_compat {
    pub use super::{
        block::serde_bincode_compat::*,
        receipt::serde_bincode_compat::*,
        transaction::{serde_bincode_compat as transaction, serde_bincode_compat::*},
    };
}

#[doc(hidden)]
pub mod private {
    pub use alloy_eips;
    pub use alloy_primitives;
    pub use alloy_rlp;
    #[cfg(feature = "serde")]
    pub use alloy_serde;
    pub use alloy_trie;
    #[cfg(feature = "arbitrary")]
    pub use arbitrary;
    #[cfg(feature = "serde")]
    pub use serde;
    #[cfg(feature = "serde")]
    pub use serde_json;
}
