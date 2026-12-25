//! #115 owned native shard opens. See RE-009-node115-owned-native-open.
use node115_db::{
    db_home::{CheckpointCandidate, CheckpointMode, DbHome, RestoreWrites},
    owned_db_home::OwnedDbDir,
    rocks_db::{
        CORE_BLOCK_SIZE, CORE_DEFAULT_CACHE_BYTES, EVM_BLOCK_SIZE, EVM_DEFAULT_CACHE_BYTES,
        RocksDbShard::{self, EvmState, Exchange, Rpc},
        WRITE_BUFFER_BYTES,
    },
};
use rocksdb::{BlockBasedOptions, Cache, DB, Direction, IteratorMode, Options};
use std::{collections::BTreeMap, io, ops::Deref, path::Path, process::Command, sync::Arc};

pub struct OwnedHome<const EVM: bool> {
    pub(super) home: String,
    dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}

/// The native database drops before the last directory reference can go away.
pub struct OwnedDatabase {
    db: DB,
    owner: Option<Arc<OwnedDbDir>>,
}

impl Deref for OwnedDatabase {
    type Target = DB;

    fn deref(&self) -> &DB {
        &self.db
    }
}

impl OwnedDatabase {
    pub fn owner(&self) -> Option<&Arc<OwnedDbDir>> {
        self.owner.as_ref()
    }

    /// Put one raw key/value pair into the default column family of this native RocksDB shard.
    pub fn put_raw(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        self.db.put(key, value).map_err(io::Error::other)
    }

    /// Delete one raw key from the default column family of this native RocksDB shard.
    pub fn delete_raw(&self, key: &[u8]) -> io::Result<()> {
        self.db.delete(key).map_err(io::Error::other)
    }

    /// Ascending raw `(key, value)` scan starting at `prefix` until keys leave `prefix`.
    pub fn scan_prefix(&self, prefix: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut rows = Vec::new();
        for item in self
            .db
            .iterator(IteratorMode::From(prefix, Direction::Forward))
        {
            let (key, value) = item.map_err(io::Error::other)?;
            if !key.starts_with(prefix) {
                break;
            }
            rows.push((key.into_vec(), value.into_vec()));
        }
        Ok(rows)
    }
}

impl<const EVM: bool> OwnedHome<EVM> {
    const SHARDS: &'static [RocksDbShard] = if EVM { &[EvmState] } else { &[Exchange, Rpc] };

    /// Register the rendered names for a private offline tree. Duplicate paths
    /// and paths containing "checkpoint" panic during registration.
    pub fn new(home: String) -> Self {
        let dirs = Self::SHARDS
            .iter()
            .map(|&shard| (shard, OwnedDbDir::new(format!("{home}/{shard}"))))
            .collect();
        Self { home, dirs }
    }

    #[inline(never)]
    fn check(&self) {
        for shard in Self::SHARDS {
            if self.home.contains(shard.dir_name()) {
                panic!("db_home contains db_bundle in path: {shard:?}");
            }
        }
    }

    /// #115 indexes the owner map before the shard group guard. Missing
    /// owners, rejected homes and native open failures unwind.
    #[inline(never)]
    pub fn open(&self, shard: RocksDbShard, gib: Option<usize>) -> OwnedDatabase {
        let owner = self.dirs[&shard].clone();
        self.check();
        Self::open_owned(owner, gib)
    }

    #[inline(always)]
    fn open_owned(owner: Arc<OwnedDbDir>, gib: Option<usize>) -> OwnedDatabase {
        let options = options_for_shard(if EVM { EvmState } else { Exchange }, gib);
        // 0x452487f sets the family count to zero. Both paths reach rocksdb_open.
        let db = DB::open(&options, owner.path()).unwrap();
        OwnedDatabase {
            db,
            owner: Some(owner),
        }
    }
}

/// Construct the binary-grounded native options without acquiring a directory
/// lease. The integrated node owns its data-directory lock at a higher layer.
pub(crate) fn options_for_shard(shard: RocksDbShard, gib: Option<usize>) -> Options {
    let evm = shard == EvmState;
    let default = if evm {
        EVM_DEFAULT_CACHE_BYTES
    } else {
        CORE_DEFAULT_CACHE_BYTES
    };
    let mib = gib
        .map(|n| n.saturating_mul(1024))
        .unwrap_or((default >> 20) as usize);
    let cache = Cache::new_lru_cache(mib.saturating_mul(1024 * 1024));
    let mut blocks = BlockBasedOptions::default();
    blocks.set_block_cache(&cache);
    blocks.set_block_size(if evm { EVM_BLOCK_SIZE } else { CORE_BLOCK_SIZE } as usize);
    let mut options = Options::default();
    options.create_if_missing(true);
    options.set_write_buffer_size(WRITE_BUFFER_BYTES as usize);
    options.set_block_based_table_factory(&blocks);
    options
}

impl OwnedHome<true> {
    /// Prepare a private offline EVM home for a selected historical row.
    /// Both directory operations are supplied by the caller. The source
    /// must be separate from the live tree. A final removal error is dropped
    /// before copying, as at 0x38b3966. See RE-009-node115-owned-evm-restore.
    pub fn from_checkpoint(
        home: &DbHome,
        selected: &CheckpointCandidate,
        mode: CheckpointMode,
        mut remove: impl FnMut(&Path) -> io::Result<()>,
        copy_tree: impl FnMut(Command) -> io::Result<()>,
    ) -> io::Result<(Self, RestoreWrites)> {
        let path = home.root().to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let owner = Self::new(path.to_owned());
        if home.root().is_dir() {
            // 0x38b3914 formats two arguments with a literal slash, even
            // when the home already ends in a separator.
            let stale = format!("{}/{EvmState}", owner.home);
            let stale = Path::new(&stale);
            if stale.is_dir() {
                let _ = super::retry::retry(|| remove(stale), std::thread::sleep);
            }
        }
        let writes = home.restore_evm_checkpoint(selected, mode, copy_tree)?;
        Ok((owner, writes))
    }
}

impl OwnedHome<true> {
    /// Reserved destination of a two-stage EVM restore, before opening its hub.
    pub fn path(&self) -> &str {
        &self.home
    }
}
