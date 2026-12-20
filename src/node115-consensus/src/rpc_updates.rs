//! Consensus RPC store update loop, Linux x86-64 node #115 at 0x4faf9c0.
//! The metered receiver owns pending-count accounting. The two store
//! operations own their locking, and the report writer owns its output.
use super::rpc_prefix::Key;
use std::sync::Arc;

pub enum Update<T, B> {
    Block(Key, Box<B>),
    Transaction(Key, Arc<T>),
}

/// Report payload before the writer attaches its own timestamp.
pub type Report = (&'static str, [(&'static str, usize); 2]);

/// Keep the reads separate. The second store is read after the first
/// store's lock has been released. This is not an atomic snapshot.
pub trait Stores<T, B> {
    fn transaction_count(&self) -> usize;
    fn block_count(&self) -> usize;
    fn store_transaction(&self, key: Key, value: Arc<T>);
    fn store_block(&self, key: Key, value: Box<B>);
}

/// Consume updates until the receiver closes. A pending receive does
/// not sample the clock. The first item and items strictly more than
/// 60 seconds after the last report are due on the #115 UTC gate.
/// The caller supplies that gate and the shared report writer.
pub async fn run<T, B>(
    mut receive: impl AsyncFnMut() -> Option<Update<T, B>>,
    stores: impl Stores<T, B>,
    mut due: impl FnMut() -> bool,
    mut report: impl FnMut(Report),
) {
    while let Some(update) = receive().await {
        if due() {
            let txs = stores.transaction_count();
            let blocks = stores.block_count();
            report((
                "Rpc store size stats",
                [
                    ("tx_hash_to_tx", txs),
                    ("block_hash_to_signed_block", blocks),
                ],
            ));
        }
        match update {
            Update::Block(key, block) => stores.store_block(key, block),
            Update::Transaction(key, tx) => stores.store_transaction(key, tx),
        }
    }
}
