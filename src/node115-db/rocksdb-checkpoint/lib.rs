#![forbid(unsafe_code)]
//! Linux x86-64 node #115. See RE-009-node115-rocksdb-checkpoint-properties.
//! Offline native DB operations on caller-owned synthetic trees only.
mod hub;
mod kv;
mod owned;
mod retry;

pub use hub::NativeHub;
pub use kv::NativeShardKvStore;
pub use owned::{OwnedDatabase, OwnedHome};

use node115_db::{
    db_home::{
        DbHome,
        publish::{self, Staging},
    },
    rocks_db::RocksDbShard,
};
use rocksdb::{DB, checkpoint::Checkpoint};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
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
    /// None means the typed marker already existed as a regular file. The
    /// inner result keeps the publication error that 0x1692ea1 discards.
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
    // The node stages below its configured base (global 0x64f06c0 + 0x18);
    // offline, the destination home stands in for it, as in the restore.
    let mut staging = Staging::new(destination.root().to_string_lossy());
    checkpoint_evm_staged(dbs, &directory, &mut staging, &mut publish::execute)
}

/// Save EvmState to an explicit checkpoint directory (0x38c3111).
/// This branch replaces the shard even if the marker already exists.
/// The caller must supply a private tree disjoint from all live databases.
/// Neither the height suffix nor the property scan applies here. The
/// marker is staged below the directory's parent and moved with `mv`.
/// Offline path checks return I/O errors. Marker errors remain in the snapshot.
///
/// # Panics
/// Directory preparation, missing EvmState and RocksDB creation failures
/// panic in that order (db/src/db_hub.rs lines 62, 66 and 68).
pub fn checkpoint_evm_at(dbs: &Databases, directory: impl AsRef<Path>) -> io::Result<Snapshot> {
    let directory = directory.as_ref();
    if !directory.is_dir() {
        fs::create_dir_all(directory).unwrap();
    }
    let db = dbs.get(&RocksDbShard::EvmState).unwrap();
    let path = checked_evm_path(dbs, directory)?;
    create(db, &path).unwrap();

    let base = directory.parent().unwrap_or(directory);
    let mut staging = Staging::new(base.to_string_lossy());
    Ok(publish_evm(directory, &mut staging, &mut publish::execute))
}

/// Fallible offline adapter for 0x1692ca0 with selector 2.
/// Create the directory, replace the shard copy, then publish the typed
/// marker at 0x1692e90 through 0x1505a50
/// (Staging::touch). A regular marker is left alone; anything else gets
/// an empty file staged below the base and moved with `mv`, so a directory
/// at the marker receives the staged file. Nothing is created exclusively
/// or synced. `run` executes the move (publish::execute runs it).
pub fn checkpoint_evm_staged<N: FnMut() -> String>(
    dbs: &Databases,
    directory: impl AsRef<Path>,
    staging: &mut Staging<N>,
    run: &mut impl FnMut(Command) -> io::Result<()>,
) -> io::Result<Snapshot> {
    let directory = directory.as_ref();
    let shard = RocksDbShard::EvmState;
    fs::create_dir_all(directory)?;
    let db = dbs
        .get(&shard)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing EvmState"))?;
    let path = checked_evm_path(dbs, directory)?;
    create(db, &path).map_err(io::Error::other)?;
    Ok(publish_evm(directory, staging, run))
}

fn checked_evm_path(dbs: &Databases, directory: &Path) -> io::Result<String> {
    let path = directory.join(RocksDbShard::EvmState.dir_name());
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
    path.into_os_string()
        .into_string()
        .map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn publish_evm<N: FnMut() -> String>(
    directory: &Path,
    staging: &mut Staging<N>,
    run: &mut impl FnMut(Command) -> io::Result<()>,
) -> Snapshot {
    let marker = RocksDbShard::EvmState.checkpoint_complete_marker_path(directory);
    Snapshot {
        directory: directory.to_owned(),
        marker: staging.touch(&marker, run),
    }
}
