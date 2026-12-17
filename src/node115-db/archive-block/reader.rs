//! Synchronous bodies of the #115 block reader's two blocking tasks.
//! The outer RPC check of the result length belongs to the caller.
use crate::{checked::CheckedArchiveRow, stored::decode_stored};
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::{NativeHub, OwnedDatabase};
use std::sync::Arc;

#[derive(Clone)]
pub struct BlockReader {
    prefix: Vec<u8>,
    db: Arc<OwnedDatabase>,
    kind: DbKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidBlockHeight(pub u64);

impl std::fmt::Display for InvalidBlockHeight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid block height: {}", self.0)
    }
}

impl std::error::Error for InvalidBlockHeight {}

#[derive(Clone, Copy)]
pub struct Scan {
    pub start: u64,
    pub end: u64,
    pub reverse: bool,
    pub limit: Option<usize>,
}

impl BlockReader {
    pub fn new(hub: &NativeHub) -> Option<Self> {
        let kind = DbKind::EvmBlocks;
        Some(Self {
            prefix: kind.prefix_bytes().to_vec(),
            db: hub.dbs.get(&RocksDbShard::Rpc)?.clone(),
            kind,
        })
    }

    pub fn kind(&self) -> DbKind {
        self.kind
    }

    #[inline(never)]
    fn key_prefix(&self) -> Vec<u8> {
        [self.prefix.clone(), Vec::new()].concat()
    }

    #[inline(never)]
    fn key(&self, height: u64) -> Vec<u8> {
        [self.key_prefix(), height.to_be_bytes().to_vec()].concat()
    }

    #[inline(never)]
    fn point(&self, height: u64) -> Option<CheckedArchiveRow> {
        let pin = self.db.get_pinned(self.key(height)).ok()??;
        decode_stored(&pin).ok()
    }

    /// At 0x2b2c08b all absent cases use the original request height.
    pub fn block(&self, height: u64) -> Result<CheckedArchiveRow, InvalidBlockHeight> {
        self.point(height).ok_or(InvalidBlockHeight(height))
    }

    pub fn range_query_inclusive(&self, start: u64, end: u64) -> Vec<CheckedArchiveRow> {
        self.scan(Scan {
            start,
            end,
            reverse: false,
            limit: None,
        })
    }

    /// Collect pairs as in 0x26983d3. The projection at 0x231bc30 moves
    /// the row out of each pair in cursor order, discarding the height.
    #[inline(never)]
    pub fn scan(&self, query: Scan) -> Vec<CheckedArchiveRow> {
        let mut rows = Vec::new();
        if query.start <= query.end && query.limit != Some(0) {
            let low = self.key(query.start);
            let high = self.key(query.end);
            let prefix = self.key_prefix();
            let mut cursor = self.db.raw_iterator();
            let far = if query.reverse {
                cursor.seek_for_prev(high);
                low
            } else {
                cursor.seek(low);
                high
            };
            while cursor.valid() {
                let Some(key) = cursor.key() else {
                    break;
                };
                let Some(suffix) = key.strip_prefix(prefix.as_slice()) else {
                    break;
                };
                if (query.reverse && key < far.as_slice())
                    || (!query.reverse && key > far.as_slice())
                {
                    break;
                }
                let Some(value) = cursor.value() else {
                    break;
                };
                if let Ok(bytes) = <[u8; 8]>::try_from(suffix)
                    && let Ok(row) = decode_stored(value)
                {
                    rows.push((u64::from_be_bytes(bytes), row));
                    if Some(rows.len()) == query.limit {
                        break;
                    }
                }
                if query.reverse {
                    cursor.prev();
                } else {
                    cursor.next();
                }
            }
        }
        rows.into_iter().map(|(_, v)| v).collect()
    }
}

#[cfg(feature = "archive-index")]
impl crate::index::ArchiveIndex {
    /// The third reader cloned at 0x232e7d0 carries the Eb route.
    pub fn block_reader(&self) -> BlockReader {
        BlockReader {
            prefix: self.blocks.prefix.clone(),
            db: Arc::clone(&self.blocks.db),
            kind: self.blocks.kind,
        }
    }
}
