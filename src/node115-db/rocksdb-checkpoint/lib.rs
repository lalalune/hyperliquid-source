#![forbid(unsafe_code)]
//! Linux x86-64 node #115. See RE-009-node115-rocksdb-checkpoint-properties.
//! Offline native DB operations on caller-owned synthetic trees only.
mod hub;
mod owned;
mod retry;

pub use hub::NativeHub;
pub use owned::{OwnedDatabase, OwnedHome};

use node115_db::{db_home::DbHome, rocks_db::RocksDbShard};
use rocksdb::{DB, checkpoint::Checkpoint};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

pub type Databases = BTreeMap<RocksDbShard, Arc<OwnedDatabase>>;
pub type Properties<'a> = BTreeMap<RocksDbShard, BTreeMap<&'a str, Option<String>>>;

/// 0x169306a..0x16930b2 records these slices in lookup order.
pub const PROPERTY_NAMES: [&str; 3] = [
    "rocksdb.cur-size-all-mem-tables",
    "rocksdb.block-cache-usage",
    "rocksdb.size-all-mem-tables",
];

/// Open all three registered shards under a shared offline home.
/// Each result retains its own directory lease.
pub fn open_all(home: &DbHome) -> Databases {
    use RocksDbShard::{EvmState, Exchange, Rpc};
    let root = home.root().to_str().expect("UTF-8 home");
    let core = OwnedHome::<false>::new(root.to_owned());
    let evm = OwnedHome::<true>::new(root.to_owned());
    Databases::from([
        (Exchange, Arc::new(core.open(Exchange, None))),
        (Rpc, Arc::new(core.open(Rpc, None))),
        (EvmState, Arc::new(evm.open(EvmState, None))),
    ])
}

/// Error and missing results share the absent value at 0x169b69b and
/// 0x16972ef. Preserve the name and continue with the next query.
pub fn properties<'a>(dbs: &Databases, names: &[&'a str; 3]) -> Properties<'a> {
    dbs.iter()
        .map(|(&shard, db)| {
            let values = names
                .iter()
                .map(|&name| (name, db.property_value(name).unwrap_or_default()))
                .collect();
            (shard, values)
        })
        .collect()
}

#[derive(Debug)]
pub struct Snapshot {
    pub directory: PathBuf,
    /// None means the typed marker already existed. The inner result
    /// preserves a returned publication error for offline observation.
    pub marker: Option<io::Result<()>>,
}

fn create(db: &DB, path: &str) -> Result<(), rocksdb::Error> {
    let checkpoint = Checkpoint::new(db)?;
    if Path::new(path).is_dir() {
        // Only a stale shard inside the chosen offline checkpoint is retried.
        // 0x1698c66 disposes of a returned removal error and tries creation.
        let _ = retry::remove_stale(path);
    }
    checkpoint.create_checkpoint(path)
}

/// Snapshot EvmState under a separate offline destination. A completed
/// checkpoint skips all property reads. The observer runs before copying.
/// Callers must keep the output tree private and separate from live DBs.
pub fn checkpoint_evm(
    dbs: &Databases,
    destination: &DbHome,
    height: u64,
    observe: impl FnOnce(&Properties<'_>),
) -> io::Result<Snapshot> {
    let directory = destination.checkpoint_dir_for_height(height);
    let shard = RocksDbShard::EvmState;
    let marker = shard.checkpoint_complete_marker_path(&directory);
    if marker.is_file() {
        return Ok(Snapshot {
            directory,
            marker: None,
        });
    }
    observe(&properties(dbs, &PROPERTY_NAMES));
    checkpoint_evm_at(dbs, &directory)
}

/// Save EvmState to an explicit checkpoint directory (0x38c3111).
/// This branch replaces the shard even if the marker already exists.
/// The caller must supply a private tree disjoint from all live databases.
/// Neither the height suffix nor the property scan applies here.
pub fn checkpoint_evm_at(dbs: &Databases, directory: impl AsRef<Path>) -> io::Result<Snapshot> {
    let directory = directory.as_ref();
    let shard = RocksDbShard::EvmState;
    fs::create_dir_all(directory)?;
    let db = dbs
        .get(&shard)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing EvmState"))?;
    let path = directory.join(shard.dir_name());
    // Reject an accidental attempt to remove an open tree in offline fixtures.
    if path.is_dir() {
        let stale = path.canonicalize()?;
        for handle in dbs.values() {
            let live = handle.path().canonicalize()?;
            if live.starts_with(&stale) || stale.starts_with(live) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
    }
    let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    create(db, path).map_err(io::Error::other)?;
    let marker = shard.checkpoint_complete_marker_path(directory);
    let publication = if marker.is_file() {
        Ok(())
    } else {
        fs::File::create_new(marker).map(drop)
    };
    Ok(Snapshot {
        directory: directory.to_owned(),
        marker: Some(publication),
    })
}
