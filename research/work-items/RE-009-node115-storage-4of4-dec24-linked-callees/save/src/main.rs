//! The EVM checkpoint save (0x38c2e00) with the reconstructed checkpoint writers as callees. Compiled only, never run.
//! Body as in RE-009-node115-current-evm-snapshot; names are inferred.
use anyhow::Context;
use base::build_mode::arguments;
use base::fu::*;
use db::{db_home::*, db_hub::{check_core_home, CoreHome, DbHub}, rocks_db::*};
use db_router::Writer;
use node115_abci::lt_hash::{LtHash, LtHashes};
use node115_checkpoint_hash::cache;
use node115_db::db_hub::DbKind;
use std::{borrow::Cow, collections::BTreeMap, fs, hint::black_box as b, sync::Arc};

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the outer layouts of the pending map and the writer are used.
#[repr(C)]
struct Route {
    pending: Option<BTreeMap<Vec<u8>, Vec<u8>>>,
    prefix: Vec<u8>,
    db: Arc<db::rocks_db::RocksDb>,
    kind: DbKind,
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
    hub: Arc<DbHub<DbHome>>,
}

/// Stand-in for the evm function 0x422f030 (740 bytes), which writes by file extension.
#[track_caller]
#[inline(never)]
fn write(hashes: &LtHashes, path: &str) -> anyhow::Result<()> {
    let bytes = cache::encode(hashes)?;
    let caller = std::panic::Location::caller();
    fs::write(path, bytes).with_context(|| format!("{caller} {path}"))
}

#[inline(always)]
fn checksum(hash: &LtHash) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hash.hash);
    hasher.finalize()
}

impl Current {
    #[inline]
    fn records(&self) -> LtHashes {
        LtHashes {
            accounts_hash: self.accounts.hash.clone(),
            contracts_hash: self.contracts.hash.clone(),
            storage_hash: self.storage.hash.clone(),
        }
    }
    /// 0x38c2580
    #[inline(never)]
    fn sidecar(&self, dir: &str) {
        let path = format!("{dir}/lt_hashes.json");
        let _ = write(&self.records(), &path);
    }
    /// 0x38c2e00
    #[inline(never)]
    pub fn save(&self, height: u64, path: Option<&str>) -> String {
        let _ = arguments();
        {
            let hashes = self.records();
            let _ = checksum(&hashes.accounts_hash);
            let _ = checksum(&hashes.contracts_hash);
            let _ = checksum(&hashes.storage_hash);
        }
        let hub = self.hub.as_ref();
        let dir = match path {
            Some(path) => {
                db::evm_db::checkpoint_to(hub, path);
                Cow::Borrowed(path)
            }
            None => Cow::Owned(hub.checkpoint_evm(height).0),
        }
        .into_owned();
        self.sidecar(&dir);
        dir
    }
}

fn main() {
    b(Current::save as *const ());
    // #115 passes the caller position to its writer, which is in another crate; a second caller keeps that argument.
    b(write as *const ());
    let p: String = std::env::args().next().unwrap();
    b(tmp_path(b(&p)));
    b(ensure_dirs(b(&p)).is_ok());
    b(is_file(&p));
    b(is_dir(&p));
    b(mv(b(&p), &p).is_ok());
    b(mv(&p, b(&p)).is_ok());
    b(write_bytes_to_file(b(&[1]), b(&p)).is_ok());
    b(write_bytes_to_file(b(&[2]), &p).is_ok());
    b(copy_dir_with_options(b(&p), &p, b(true)).is_ok());
    b(copy_dir_with_options(&p, b(&p), b(false)).is_ok());
    b(remove_dir(&p).is_ok());
    b(remove_dir(b(&p)).is_ok());
    b(base::shell::searches(b(&p), &p));
    drop(b(base::singleton_set::Singleton::new("a", b(&p))));
    b(base::singleton_set::Singleton::new as *const ());
    let hub = DbHub { home: DbHome(p.clone()), dbs: b(Default::default()) };
    b(hub.checkpoint_evm(b(1)));
    b(hub.checkpoint_evm(b(2)));
    let dir = b(db::owned_db_home::OwnedDbDir::new(b(p.clone())));
    b(dir.path());
    drop(dir);
    b(db::owned_db_home::OwnedDbDir::new as *const ());
    check_core_home(b(&CoreHome::Default));
    check_core_home(b(&CoreHome::Custom(p.clone())));
    check_evm_home(b(&DbHome(p.clone())));
    check_evm_home(b(&hub.home));
    b(hub.has_evm_checkpoint(b(3)));
    db::evm_db::checkpoint_to(&hub, b(&p));
    db::evm_db::checkpoint_to(&hub, &p);
    b(RocksDbShard::Rpc).mark_checkpoint_complete(&p);
    b(b(RocksDbShard::Exchange).is_checkpoint_complete(&p));
    b(evm_hub::hub as *const ());
    b(evm_db::restore_latest as *const ());
    b(evm_db::restore_row as *const ());
    b(evm_db::heights as *const ());
    b(evm_db::maintenance::prune as *const ());
    b(gossip_db::checkpoint as *const ());
    b(core_db::hub as *const ());
    b(others(&p).is_ok());
}
