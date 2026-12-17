// Shared by the save and exact-height restore comparisons.
use db_router::Writer;
use node115_abci::lt_hash::{LtHash, LtHashes};
use node115_checkpoint_hash::cache;
use node115_db::{
    db_hub::DbKind,
    rocks_db::RocksDbShard::{self, EvmState},
};
use node115_rocksdb_checkpoint::{NativeHub, OwnedDatabase, checkpoint_evm_at};
use std::{collections::BTreeMap, fs, path::Path, sync::Arc};

// The pending map and hourly writer are absent for all three EVM routes.
// Only their outer layouts are used. See RE-009-node115-db-router-construction.
struct Table {
    prefix: Vec<u8>,
    db: Arc<OwnedDatabase>,
    kind: DbKind,
}
#[repr(C)]
struct Route {
    pending: Option<BTreeMap<Vec<u8>, Vec<u8>>>,
    table: Table,
    writer: Option<Writer>,
}
#[repr(C)]
struct Hashed {
    route: Route,
    hash: LtHash,
}
#[repr(C)]
pub struct Current {
    accounts: Hashed,
    contracts: Hashed,
    storage: Hashed,
    pub hub: Arc<NativeHub>,
}

#[track_caller]
#[inline(never)]
fn write(hashes: &LtHashes, path: &str) -> anyhow::Result<()> {
    let bytes = cache::encode(hashes)?;
    use anyhow::Context;
    let caller = std::panic::Location::caller();
    fs::write(path, bytes).with_context(|| format!("{caller} {path}"))
}

#[inline(never)]
fn direct(hub: &NativeHub, path: &str, shard: RocksDbShard) {
    assert_eq!(shard, EvmState);
    let _result = checkpoint_evm_at(&hub.dbs, Path::new(path)).unwrap();
}
#[inline(always)]
fn checksum(hash: &LtHash) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hash.hash);
    hasher.finalize()
}
impl Current {
    pub fn new(hub: Arc<NativeHub>, hashes: LtHashes) -> Self {
        let hashed = |kind: DbKind, hash| Hashed {
            route: Route {
                pending: None,
                table: Table {
                    prefix: kind.prefix_bytes().to_vec(),
                    db: hub.dbs[&EvmState].clone(),
                    kind,
                },
                writer: None,
            },
            hash,
        };
        Self {
            accounts: hashed(DbKind::EvmStateAccounts, hashes.accounts_hash),
            contracts: hashed(DbKind::EvmStateContracts, hashes.contracts_hash),
            storage: hashed(DbKind::EvmStateStorage, hashes.storage_hash),
            hub,
        }
    }
    #[inline]
    pub fn records(&self) -> LtHashes {
        LtHashes {
            accounts_hash: self.accounts.hash.clone(),
            contracts_hash: self.contracts.hash.clone(),
            storage_hash: self.storage.hash.clone(),
        }
    }
    #[inline(never)]
    fn sidecar(&self, dir: &str) {
        let path = format!("{dir}/lt_hashes.json");
        let _ = write(&self.records(), &path);
    }
    #[inline(never)]
    // 0x38c3101. A supplied directory is copied after the checkpoint.
    // A generated one moves directly into the return value.
    pub fn save(&self, height: u64, path: Option<&str>) -> String {
        static BUILD_MODE: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| dir_lifetime::build_mode::build_mode(std::env::args()));
        let _ = &*BUILD_MODE;
        {
            let hashes = self.records();
            let _ = checksum(&hashes.accounts_hash);
            let _ = checksum(&hashes.contracts_hash);
            let _ = checksum(&hashes.storage_hash);
        }
        let hub = self.hub.as_ref();
        let dir = match path {
            Some(path) => {
                direct(hub, path, EvmState);
                std::borrow::Cow::Borrowed(path)
            }
            None => std::borrow::Cow::Owned(current_evm_snapshot::automatic(hub, height)),
        }
        .into_owned();
        self.sidecar(&dir);
        dir
    }
}
