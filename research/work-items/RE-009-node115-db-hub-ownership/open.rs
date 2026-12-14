#![forbid(unsafe_code)]
use node115_db::owned_db_home::{OpenProfile, OwnedDbDir, OwnedDbOpenConfig};
use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::path::Path;
use std::sync::Arc;

#[inline(never)]
pub fn ensure_dirs(path: &str) -> anyhow::Result<()> {
    let dir = if let Some(parent) = Path::new(path).parent() {
        parent.to_str().unwrap_or(path)
    } else {
        path
    };
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

pub struct Database {
    pub owner: Arc<OwnedDbDir>,
    pub store: PersistentShardKvStore,
    pub config: OwnedDbOpenConfig,
}

impl Database {
    /// Return a weak witness to observe lifetime after releasing this handle.
    pub fn release(self: Arc<Self>) -> std::sync::Weak<OwnedDbDir> {
        Arc::downgrade(&self.owner)
    }

    #[inline(never)]
    pub fn open(
        root: &str,
        owner: Arc<OwnedDbDir>,
        shard: RocksDbShard,
        cache: Option<u64>,
    ) -> Self {
        let profile = match shard {
            RocksDbShard::EvmState => OpenProfile::Live,
            _ => OpenProfile::Slow,
        };
        let config =
            OwnedDbOpenConfig::for_profile(profile, cache.is_some() as u8, cache.unwrap_or(0));
        let store = PersistentShardKvStore::open(Path::new(root), shard).unwrap();
        assert_eq!(store.root_dir(), Path::new(owner.path()));
        Self {
            owner,
            store,
            config,
        }
    }
}

pub fn open_directory(dir: String) -> Arc<OwnedDbDir> {
    OwnedDbDir::new(dir)
}

#[inline(never)]
pub fn is_dir(dir: &str) -> bool {
    if !Path::new(dir).exists() {
        return false;
    }
    match std::fs::metadata(dir) {
        Ok(metadata) => metadata.is_dir(),
        Err(_error) => {
            let _ = &*BUILD_MODE;
            false
        }
    }
}
use global_constants::STATIC_CONFIG;
use std::{collections::BTreeMap, fmt};
#[derive(Clone)]
pub enum CoreHome {
    Default,
    Custom(String),
}

impl fmt::Display for CoreHome {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => write!(f, "{}/hyperliquid_data/db_hub", STATIC_CONFIG.cham_dir),
            Self::Custom(path) => write!(f, "{path}"),
        }
    }
}
#[derive(Clone)]
pub struct EvmHome(pub String);
impl fmt::Display for EvmHome {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

pub struct Owned<H> {
    pub home: H,
    pub dirs: BTreeMap<RocksDbShard, Arc<OwnedDbDir>>,
}

impl<H: fmt::Display> Owned<H> {
    #[inline(never)]
    pub fn open(&self, shard: RocksDbShard, cache: Option<u64>) -> Database {
        let owner = self.dirs[&shard].clone();
        Database::open(&self.home.to_string(), owner, shard, cache)
    }
}

use std::sync::LazyLock;
#[path = "../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;
static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| build_mode::build_mode(std::env::args()));

pub fn initialize_build_mode() {
    let _ = &*BUILD_MODE;
}
