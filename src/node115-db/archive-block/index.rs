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

pub(crate) use table::Table;

/// Table lives in its own module (and so its own codegen unit) apart from
/// ArchiveIndex. The cross-unit callers keep read on the C ABI with the
/// &DB argument of get_pinned unpromoted, as at 0x2698760.
mod table {
    use super::*;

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
        /// Decode a found pin. The decoder error is dropped before the pin and the
        /// pin before the formatted diagnostic, which read discards.
        #[inline]
        fn lookup<T: serde::de::DeserializeOwned, P: std::ops::Deref<Target = [u8]>>(
            found: Option<P>,
        ) -> Result<Option<T>, String> {
            let Some(pin) = found else {
                return Ok(None);
            };
            let input = &pin[..];
            let decoded = {
                let mut de = rmp_serde::Deserializer::from_read_ref(input);
                de.set_max_depth(32);
                T::deserialize(&mut de)
            };
            match decoded {
                Ok(value) => Ok(Some(value)),
                Err(err) => Err(format!("{err}: {}", encoded_input(input))),
            }
        }

        #[inline]
        fn lookup_u64<P: std::ops::Deref<Target = [u8]>>(found: Option<P>) -> Option<u64> {
            let pin = found?;
            let _error = {
                let pin = pin;
                let input = &pin[..];
                let decoded = {
                    let mut de = rmp_serde::Deserializer::from_read_ref(input);
                    de.set_max_depth(32);
                    u64::deserialize(&mut de)
                };
                match decoded {
                    Ok(value) => return Some(value),
                    Err(err) => format!("{err}: {}", encoded_input(input)),
                }
            };
            None
        }

        /// 0x2698760 (EvmTxLookup). Storage errors return None directly; the two
        /// key concatenations share one stack slot because prefix ends inside
        /// the first array element.
        #[inline(never)]
        #[track_caller]
        pub(crate) fn read<T: serde::de::DeserializeOwned>(&self, hash: &[u8; 32]) -> Option<T> {
            let db = self.db.as_ref();
            let found = match db.get_pinned({
                [
                    {
                        let length = self.prefix.len();
                        debug_assert!(length <= isize::MAX as usize);
                        let prefix = [self.prefix.clone(), hash.to_vec()].concat();
                        prefix
                    },
                    Vec::new(),
                ]
                .concat()
            }) {
                Ok(found) => found,
                Err(_e) => return None,
            };
            match Self::lookup(found) {
                Ok(value) => value,
                Err(_) => None,
            }
        }

        /// u64 counterpart of read, kept separate so the EvmTxLookup instantiation is unchanged.
        #[inline(never)]
        #[track_caller]
        pub(crate) fn read_u64(&self, hash: &[u8; 32]) -> Option<u64> {
            let db = self.db.as_ref();
            let found = db
                .get_pinned({
                    [
                        {
                            let length = self.prefix.len();
                            debug_assert!(length <= isize::MAX as usize);
                            let prefix = [self.prefix.clone(), hash.to_vec()].concat();
                            prefix
                        },
                        Vec::new(),
                    ]
                    .concat()
                })
                .ok()
                .flatten();
            Self::lookup_u64(found)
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
        self.numbers.read_u64(hash)
    }
}
