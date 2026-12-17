//! Four evm_store consumers of the shared block read (node #115).
use crate::block_read::{read_by_number, BlockReader, BlockSelector, BlockStore};

/// A block's leading 888 bytes are kept for all four projections.
/// Only the system transaction query also retains the receipt vector.
pub trait StoredBlock: Sized {
    type Core;
    type Receipts;
    fn into_core(self) -> Self::Core;
    fn into_parts(self) -> (Self::Core, Self::Receipts);
}

pub trait BlockCore: Sized {
    type Transaction;
    type FullBlock;
    type Error;
    fn transaction(self, index: u64) -> Result<Option<Self::Transaction>, Self::Error>;
    fn block(self, full: bool) -> Result<Self::FullBlock, Self::Error>;
    fn transaction_count(&self) -> u64;
}

pub trait SystemTransactions<B: StoredBlock> {
    type Output;
    type Error;
    fn system_transactions(&self, core: B::Core, receipts: B::Receipts) -> Self::Output;
}

/// evm_store.rs:322. A missing block short-circuits the index lookup.
pub async fn transaction<R, S, B, C>(
    store: &S,
    selector: BlockSelector,
    index: u64,
    head: u64,
    options: R::Options,
) -> Result<Option<C::Transaction>, C::Error>
where
    R: BlockReader<Block = B>,
    S: BlockStore<Reader = R>,
    B: StoredBlock<Core = C>,
    C: BlockCore,
    C::Error: From<S::Error>,
{
    let Some(core) = read_by_number(store, selector, head, options)
        .await?
        .map(B::into_core)
    else {
        return Ok(None);
    };
    core.transaction(index)
}

/// evm_store.rs:258. The flag is retained across suspension.
pub async fn block<R, S, B, C>(
    store: &S,
    selector: BlockSelector,
    head: u64,
    full: bool,
    options: R::Options,
) -> Result<Option<C::FullBlock>, C::Error>
where
    R: BlockReader<Block = B>,
    S: BlockStore<Reader = R>,
    B: StoredBlock<Core = C>,
    C: BlockCore,
    C::Error: From<S::Error>,
{
    let Some(core) = read_by_number(store, selector, head, options)
        .await?
        .map(B::into_core)
    else {
        return Ok(None);
    };
    core.block(full).map(Some)
}

/// evm_store.rs:225. The count occupies the low limb at output +16.
pub async fn count<R, S, B, C>(
    store: &S,
    selector: BlockSelector,
    head: u64,
    options: R::Options,
) -> Result<Option<[u64; 4]>, S::Error>
where
    R: BlockReader<Block = B>,
    S: BlockStore<Reader = R>,
    B: StoredBlock<Core = C>,
    C: BlockCore,
{
    let Some(core) = read_by_number(store, selector, head, options)
        .await?
        .map(B::into_core)
    else {
        return Ok(None);
    };
    Ok(Some([core.transaction_count(), 0, 0, 0]))
}

/// evm_store.rs:342. Preserve the client reference until conversion at 0x232dff0.
pub async fn system<R, S, B, T>(
    store: &S,
    selector: BlockSelector,
    client: &T,
    head: u64,
    options: R::Options,
) -> Result<Option<T::Output>, T::Error>
where
    R: BlockReader<Block = B>,
    S: BlockStore<Reader = R>,
    B: StoredBlock,
    T: SystemTransactions<B>,
    T::Error: From<S::Error>,
{
    let Some((core, receipts)) = read_by_number(store, selector, head, options)
        .await?
        .map(B::into_parts)
    else {
        return Ok(None);
    };
    Ok(Some(client.system_transactions(core, receipts)))
}
