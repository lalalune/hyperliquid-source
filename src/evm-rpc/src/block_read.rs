//! Shared block read at node #115 ELF VA 0x2a0bf50 (evm_store.rs:488).
use core::future::Future;

/// Selector order follows the six entries at 0x6012b4.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockSelector {
    Latest,
    Finalized,
    Safe,
    Earliest,
    Pending,
    Number(u64),
}

impl BlockSelector {
    pub(crate) fn from_number(sel: node115_block_number_text::NumberSelector) -> Option<Self> {
        Some(match sel.raw_mode {
            0 => Self::Latest,
            1 => Self::Finalized,
            2 => Self::Safe,
            3 => Self::Earliest,
            4 => Self::Pending,
            5 => Self::Number(sel.number?),
            _ => return None,
        })
    }

    pub(crate) fn height(self, head: u64) -> Option<u64> {
        Some(match self {
            Self::Latest | Self::Finalized | Self::Safe => head,
            Self::Earliest => 0,
            Self::Pending => return None,
            Self::Number(n) => n,
        })
    }
}

/// The inner read takes ownership of a cloned reader and the request options.
pub trait BlockReader: Clone {
    type Block;
    type Options: Copy;
    type Failure;

    fn read_block(
        self,
        height: u64,
        options: Self::Options,
    ) -> impl Future<Output = Result<Self::Block, Self::Failure>>;
}

pub trait BlockStore {
    type Reader: BlockReader;
    type Error: From<<Self::Reader as BlockReader>::Failure>;

    fn reader(&self) -> &Self::Reader;
}

/// Pending has no stored block. The other named selectors use the supplied
/// head except for earliest, which reads height zero even for an empty head.
pub async fn read_by_number<R: BlockReader, S: BlockStore<Reader = R>>(
    store: &S,
    selector: BlockSelector,
    head: u64,
    options: R::Options,
) -> Result<Option<R::Block>, S::Error> {
    let Some(height) = selector.height(head) else {
        return Ok(None);
    };
    let block = store.reader().clone().read_block(height, options).await?;
    Ok(Some(block))
}
