use crate::{db_home::Shards, owned_db_home::OwnedDbDir};
use anyhow::Result;
use rocksdb::{checkpoint::Checkpoint, BlockBasedOptions, Cache, Options, DB};
use std::{fmt, sync::Arc};

pub struct RocksDb {
    pub db: DB,
    pub owner: Option<Arc<OwnedDbDir>>,
}

/// The first overflow check depends on the presence of an override.
#[inline(always)]
fn cache_bytes(gib: Option<usize>, default: usize) -> usize {
    let overflow = gib.is_some_and(|n| n >> 54 != 0);
    let mib = gib.map(|n| n << 10).unwrap_or(default << 10);
    let mib = if overflow {
        std::hint::cold_path();
        usize::MAX
    } else {
        mib
    };
    mib.saturating_mul(1 << 20)
}

impl RocksDb {
    #[inline]
    pub fn open_owned<H: Shards>(dir: Arc<OwnedDbDir>, gib: Option<usize>) -> Self {
        let mut blocks = BlockBasedOptions::default();
        blocks.set_block_cache(&Cache::new_lru_cache(cache_bytes(gib, H::CACHE_GIB)));
        blocks.set_block_size(H::BLOCK);
        let mut options = Options::default();
        options.create_if_missing(true);
        options.set_write_buffer_size(128 << 20);
        options.set_block_based_table_factory(&blocks);























        let db = DB::open(&options, dir.path()).unwrap();
        Self { db, owner: Some(dir) }
    }

    /// 0x1698c00
    pub(crate) fn create_checkpoint(&self, dir: &str) -> Result<()> {
        let checkpoint = Checkpoint::new(&self.db)?;
        if base::fu::is_dir(dir) {
            let _ = base::fu::remove_dir(dir);
        }
        checkpoint.create_checkpoint(dir)?;
        Ok(())
    }

    pub fn property(&self, name: &str) -> Option<String> {
        self.db.property_value(name).unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

impl fmt::Display for RocksDbShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exchange => f.pad(Self::Exchange.name()),
            Self::Rpc => f.pad(Self::Rpc.name()),
            Self::EvmState => f.pad(Self::EvmState.name()),
        }
    }
}

impl RocksDbShard {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Exchange => "Exchange",
            Self::Rpc => "Rpc",
            Self::EvmState => "EvmState",
        }
    }

    pub fn dir_in(self, dir: &str) -> String {
        format!("{dir}/{self}")
    }

    /// 0x1696b90; its callers in other codegen units reach it without the GOT, so it is not exported.
    fn checkpoint_marker(self, dir: &str) -> String {
        let name = self.to_string();
        let root = dir;
        format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
    }

    /// 0x1696b10
    pub fn mark_checkpoint_complete(self, dir: &str) {
        base::fu::create_empty_file(&self.checkpoint_marker(dir));
    }

    pub fn is_checkpoint_complete(self, dir: &str) -> bool {
        base::fu::is_file(&self.checkpoint_marker(dir))
    }
}
