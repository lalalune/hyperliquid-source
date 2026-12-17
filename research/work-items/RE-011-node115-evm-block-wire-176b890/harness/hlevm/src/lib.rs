//! Model of the node-side EVM block and its conversion into the Reth115 wire block. MIT.
use once_cell::sync::OnceCell;
use rethp::{Header, TransactionSigned, TransactionSignedWire, Withdrawal};

/// Header with its lazily computed hash.
pub struct CachedHeader {
    pub header: Header,
    pub hash: OnceCell<[u8; 32]>,
}
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Vec<Withdrawal>>,
}
/// Header first, as in the target; the real crate reaches this order through its own field types.
#[repr(C)]
pub struct EvmBlock {
    pub header: CachedHeader,
    pub body: BlockBody,
}

pub struct SealedHeaderWire {
    pub hash: [u8; 32],
    pub header: Header,
}
pub struct BlockBodyWire {
    pub transactions: Vec<TransactionSignedWire>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Vec<Withdrawal>>,
}
#[repr(C)]
pub struct SealedBlockWire {
    pub header: SealedHeaderWire,
    pub body: BlockBodyWire,
}
pub enum EvmBlockWire {
    Reth115(SealedBlockWire),
}

/// 0x176b890: the node block as the Reth115 wire block (hash filled on demand).
impl From<EvmBlock> for SealedBlockWire {
    fn from(b: EvmBlock) -> Self {
        let hash = *b.header.hash.get_or_init(|| b.header.header.hash_slow());
        let b = b;
        let EvmBlock { header, body: BlockBody { transactions, ommers, withdrawals } } = b;
        SealedBlockWire {
            header: SealedHeaderWire { hash, header: header.header },
            body: BlockBodyWire { transactions: transactions.into_iter().map(Into::into).collect(), ommers, withdrawals },
        }
    }
}
