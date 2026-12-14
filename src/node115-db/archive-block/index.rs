//! #115 hash-keyed transaction and block-number tables.
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::{NativeHub, OwnedDatabase};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmTxLookup {
    pub block_number: u64,
    pub index: u64,
}

pub(crate) struct Table {
    pub(crate) prefix: Vec<u8>,
    pub(crate) db: Arc<OwnedDatabase>,
    pub(crate) kind: DbKind,
}

#[inline(never)]
fn encoded_input(input: &[u8]) -> String {
    base64::encode(input)
}

impl Clone for Table {
    fn clone(&self) -> Self {
        // Preserve the Vec length bound during the clone at 0x232e7d0.
        let n = self.prefix.len();
        debug_assert!(n <= isize::MAX as usize);
        Self {
            prefix: self.prefix.clone(),
            db: self.db.clone(),
            kind: self.kind,
        }
    }
}

impl Table {
    #[inline(never)]
    #[track_caller]
    fn read<T: serde::de::DeserializeOwned>(&self, hash: &[u8; 32]) -> Option<T> {
        let db = self.db.as_ref();
        let length = self.prefix.len();
        debug_assert!(length <= isize::MAX as usize);
        let key = {
            let prefix = [self.prefix.clone(), hash.to_vec()].concat();
            [prefix, Vec::new()].concat()
        };
        let Ok(Some(pin)) = db.get_pinned(key) else {
            return None;
        };
        let mut de = rmp_serde::Deserializer::from_read_ref(&pin[..]);
        de.set_max_depth(32);
        match T::deserialize(&mut de) {
            Ok(value) => Some(value),
            Err(err) => {
                // The target formats and discards this private value.
                let diagnostic = format!("{err}: {}", encoded_input(&pin));
                drop(err);
                drop(diagnostic);
                None
            }
        }
    }
}

#[derive(Clone)]
pub struct ArchiveIndex {
    pub(crate) txs: Table,
    pub(crate) numbers: Table,
    pub(crate) blocks: Table,
}

impl ArchiveIndex {
    pub fn new(hub: &NativeHub) -> Option<Self> {
        let db = hub.dbs.get(&RocksDbShard::Rpc)?;
        let table = |kind: DbKind| Table {
            prefix: kind.prefix_bytes().to_vec(),
            db: Arc::clone(db),
            kind,
        };
        Some(Self {
            txs: table(DbKind::EvmTxs),
            numbers: table(DbKind::EvmBlockNumbers),
            blocks: table(DbKind::EvmBlocks),
        })
    }

    pub fn kinds(&self) -> [DbKind; 3] {
        [self.txs.kind, self.numbers.kind, self.blocks.kind]
    }

    /// 0x2698760. Missing pins, storage errors and invalid records return None.
    pub fn transaction(&self, hash: &[u8; 32]) -> Option<EvmTxLookup> {
        self.txs.read(hash)
    }

    /// 0x2698b20. The key uses the digest in the order supplied.
    pub fn block_number(&self, hash: &[u8; 32]) -> Option<u64> {
        self.numbers.read(hash)
    }
}
