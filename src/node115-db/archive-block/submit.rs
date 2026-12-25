//! Database submissions from the RPC archive group at #115 0x5b57860.
//! See RE-009-i3910-pair23-B-archive-submit and RE-009-i3910-native-archive.

use crate::{
    EvmBlockWire,
    checked::SignedTransaction,
    index::ArchiveIndex,
    wire::{ArchiveRow, TransactionSignedWire},
};
use alloy_primitives::B256;
use node115_db::db_hub::DbKind;

impl ArchiveIndex {
    /// Submit one supplied event's database rows, without optional file writers
    /// or pending-key tracking. All three tables share the RPC shard.
    ///
    /// The sealed header hash is used as supplied. This does no read-side
    /// validation. Writes are independent and best effort, so partial results
    /// are observable even when a later event replaces the same height.
    pub fn submit(&self, row: &ArchiveRow) {
        row.submit_with(
            // The signed wire pairs omit the in-memory hash cache.
            |_, tx| *SignedTransaction::from(tx.clone()).tx_hash(),
            |key, value| self.blocks.db.write_single(&key, &value),
        );
    }
}

impl ArchiveRow {
    /// Emit the database part of the RPC event (0x5b57860). A live block
    /// has cached transaction hashes, while a decoded row must compute them.
    /// Each call to `write` is one independent, best-effort submission.
    pub fn submit_with<W>(
        &self,
        mut transaction_hash: impl FnMut(usize, &TransactionSignedWire) -> B256,
        write: impl FnMut(Vec<u8>, Vec<u8>) -> Result<(), W>,
    ) {
        let EvmBlockWire::Reth115(block) = &self.block;
        let hashes = block
            .body
            .transactions
            .iter()
            .enumerate()
            .map(|(index, tx)| transaction_hash(index, tx));
        submit_rows(
            block.header.header.number,
            block.header.hash,
            hashes,
            || self.encode_named(),
            write,
        );
    }
}

fn submit_rows<E, W>(
    height: u64,
    block_hash: B256,
    hashes: impl IntoIterator<Item = B256>,
    encode_block: impl FnOnce() -> Result<Vec<u8>, E>,
    mut write: impl FnMut(Vec<u8>, Vec<u8>) -> Result<(), W>,
) {
    // 0x5b57909, 0x5b57973, 0x5b579af. Each error is dropped before
    // constructing the next row. In particular, there is no early return.
    let _ = write(
        DbKind::EvmBlockNumbers.prefixed_key(block_hash.as_slice()),
        rmp_serde::to_vec(&height).unwrap_or_default(),
    );
    for (index, hash) in hashes.into_iter().enumerate() {
        let _ = write(
            DbKind::EvmTxs.prefixed_key(hash.as_slice()),
            rmp_serde::to_vec(&(height, index as u64)).unwrap_or_default(),
        );
    }
    // 0x5828d26..0x5828d8b still puts a zero-length value on encoding failure.
    let _ = write(
        DbKind::EvmBlocks.prefixed_key(&height.to_be_bytes()),
        encode_block().unwrap_or_default(),
    );
}

#[cfg(test)]
mod tests;
