#![forbid(unsafe_code)]
use db_router::Writer;
use node115_abci::lt_hash::{LT_HASH_REBUILD_BATCH_SIZE, LtHash, LtHashes};
use node115_checkpoint_hash::{self as hashes, cache};
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard::EvmState};
use node115_rocksdb_checkpoint::{NativeHub, OwnedDatabase, OwnedHome};
use std::{
    collections::BTreeMap,
    fs,
    hint::black_box,
    sync::{Arc, LazyLock},
    time::Instant,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| dir_lifetime::build_mode::build_mode(std::env::args()));
struct Table {
    prefix: Vec<u8>,
    db: Arc<OwnedDatabase>,
    kind: DbKind,
}
// The optional trees remain empty. N fixes a measured entry stride only.
struct Route<const N: usize> {
    table: Table,
    writer: Option<Writer>,
    pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
}
struct Hashed<const N: usize> {
    route: Route<N>,
    hash: LtHash,
}
#[repr(C)]
struct Current {
    accounts: Hashed<5>,
    contracts: Hashed<8>,
    storage: Hashed<14>,
    hub: Arc<NativeHub>,
}
// Only the path is consumed here. Height selection has already happened.
struct Selected {
    path: String,
    height: u64,
}
#[inline(never)]
fn route<const N: usize>(kind: DbKind, hub: &NativeHub) -> Route<N> {
    assert_eq!(kind.shard_id(), 2);
    Route {
        table: Table {
            prefix: kind.prefix_bytes().to_vec(),
            db: hub.dbs[&EvmState].clone(),
            kind,
        },
        writer: None,
        pending: None,
    }
}
#[inline(never)]
fn scan<const N: usize>(t: &Table, size: usize, total: LtHash) -> LtHash {
    let seek = t.db.iterator(rocksdb::IteratorMode::From(
        &t.prefix,
        rocksdb::Direction::Forward,
    ));
    let kind = match N {
        5 => DbKind::EvmStateAccounts,
        8 => DbKind::EvmStateContracts,
        14 => DbKind::EvmStateStorage,
        _ => unreachable!(),
    };
    assert_eq!(kind, t.kind);
    hashes::rebuild_table(kind, seek, size, total).unwrap()
}
#[inline(always)]
fn checksum(hash: &LtHash) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hash.hash);
    hasher.finalize()
}
#[inline(never)]
fn hashed<const N: usize>(route: Route<N>, cached: Option<LtHash>) -> Hashed<N> {
    if let Some(ref hash) = cached {
        let _ = &*BUILD_MODE;
        return Hashed {
            route,
            hash: hash.clone(),
        };
    }
    let _ = &*BUILD_MODE;
    let start = Instant::now();
    let hash = scan::<N>(&route.table, LT_HASH_REBUILD_BATCH_SIZE, LtHash::new());
    let _ = &*BUILD_MODE;
    let _ = checksum(&hash);
    let _ = start.elapsed();
    Hashed { route, hash }
}
#[track_caller]
#[inline(never)]
fn read(path: &str) -> anyhow::Result<LtHashes> {
    use anyhow::Context;
    let caller = std::panic::Location::caller();
    let bytes = fs::read_to_string(path).with_context(|| format!("{caller} {path}"))?;
    Ok(cache::decode(bytes.as_bytes())?)
}

#[track_caller]
#[inline(never)]
pub fn write(hashes: &LtHashes, path: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    let caller = std::panic::Location::caller();
    std::fs::write(path, cache::encode(hashes)?).with_context(|| format!("{caller} {path}"))
}

impl Current {
    #[inline(never)]
    fn sidecar(&self, dir: &str) {
        let path = format!("{dir}/lt_hashes.json");
        let hashes = LtHashes {
            accounts_hash: self.accounts.hash.clone(),
            contracts_hash: self.contracts.hash.clone(),
            storage_hash: self.storage.hash.clone(),
        };
        let _ = write(&hashes, &path);
    }
    #[inline(never)]
    fn load(hub: Arc<NativeHub>, row: &Selected) -> Self {
        let dir = row.path.as_str();
        let path = format!("{dir}/lt_hashes.json");
        let (a, c, s) = match read(&path) {
            Ok(ref h) => {
                let _ = &*BUILD_MODE;
                (
                    Some(h.accounts_hash.clone()),
                    Some(h.contracts_hash.clone()),
                    Some(h.storage_hash.clone()),
                )
            }
            Err(_error) => (None, None, None),
        };
        let accounts = hashed(route(DbKind::EvmStateAccounts, &hub), a);
        let contracts = hashed(route(DbKind::EvmStateContracts, &hub), c);
        let storage = hashed(route(DbKind::EvmStateStorage, &hub), s);
        let current = Self {
            accounts,
            contracts,
            storage,
            hub,
        };
        current.sidecar(row.path.as_str());
        current
    }
}
fn keep<const N: usize>() {
    black_box(scan::<N> as fn(&Table, usize, LtHash) -> LtHash);
    black_box(route::<N> as fn(DbKind, &NativeHub) -> Route<N>);
    black_box(hashed::<N> as fn(Route<N>, Option<LtHash>) -> Hashed<N>);
}
fn main() {
    black_box(Current::sidecar as fn(&Current, &str));
    black_box(write as fn(&LtHashes, &str) -> anyhow::Result<()>);
    black_box(read as fn(&str) -> anyhow::Result<LtHashes>);
    keep::<5>();
    keep::<8>();
    keep::<14>();
    let load = black_box(Current::load as fn(Arc<NativeHub>, &Selected) -> Current);
    let path = std::env::args().nth(1).unwrap();
    assert!(std::path::Path::new(&path).is_absolute());
    fs::create_dir(&path).unwrap();
    let live = format!("{path}/live");
    let hub = OwnedHome::<true>::new(live.clone()).into_hub(None);

    use std::mem::offset_of;
    assert_eq!(size_of::<Route<5>>(), 248);
    assert_eq!(size_of::<Hashed<8>>(), 2312);
    assert_eq!(size_of::<Current>(), 0x1b20);
    assert_eq!(
        [
            offset_of!(Current, accounts),
            offset_of!(Current, contracts),
            offset_of!(Current, storage),
            offset_of!(Current, hub)
        ],
        [0, 0x908, 0x1210, 0x1b18]
    );
    assert_eq!(
        [
            offset_of!(Route<5>, pending),
            offset_of!(Route<5>, table),
            offset_of!(Route<5>, writer),
            offset_of!(Hashed<5>, hash)
        ],
        [0, 32, 72, 248]
    );
    assert_eq!(offset_of!(Selected, path), 0);
    let row = Selected {
        path: format!("{path}/checkpoint/115"),
        height: 115,
    };
    fs::create_dir_all(&row.path).unwrap();
    let side = std::path::Path::new(&row.path).join("lt_hashes.json");
    let db = hub.dbs[&EvmState].clone();
    let account = [b"Ea".as_slice(), &[1; 20]].concat();
    db.put(&account, [0x80]).unwrap();
    db.put([b"Ec".as_slice(), &[2; 32]].concat(), [0xc4, 1, 0x60])
        .unwrap();
    db.put(
        [b"Es".as_slice(), &[3; 52]].concat(),
        [vec![0xc4, 32], vec![4; 32]].concat(),
    )
    .unwrap();
    db.put(b"Ea_bad", [0x80]).unwrap();
    db.put(b"Et", [0x80]).unwrap();
    let reference = || {
        hashes::rebuild(|prefix| {
            db.iterator(rocksdb::IteratorMode::From(
                prefix,
                rocksdb::Direction::Forward,
            ))
        })
        .unwrap()
    };
    let initial = reference();
    assert_eq!(
        [
            initial.accounts_hash.n_bytes,
            initial.contracts_hash.n_bytes,
            initial.storage_hash.n_bytes
        ],
        [92, 33, 84]
    );
    fn check<const N: usize>(table: &Hashed<N>, kind: DbKind, h: &LtHash, db: &Arc<OwnedDatabase>) {
        assert_eq!(table.route.table.kind, kind);
        assert_eq!(table.route.table.prefix, kind.prefix_bytes());
        assert!(Arc::ptr_eq(&table.route.table.db, db));
        assert!(table.route.pending.is_none() && table.route.writer.is_none());
        assert_eq!(&table.hash, h);
        assert_eq!(checksum(h).as_bytes(), &h.checksum());
    }
    let verify = |want: &LtHashes| {
        let value = load(hub.clone(), &row);
        assert!(Arc::ptr_eq(&value.hub, &hub));
        assert_eq!(Arc::strong_count(&db), 5);
        assert_eq!(Arc::strong_count(&hub), 2);
        check(
            &value.accounts,
            DbKind::EvmStateAccounts,
            &want.accounts_hash,
            &db,
        );
        check(
            &value.contracts,
            DbKind::EvmStateContracts,
            &want.contracts_hash,
            &db,
        );
        check(
            &value.storage,
            DbKind::EvmStateStorage,
            &want.storage_hash,
            &db,
        );
        drop(value);
        assert_eq!(Arc::strong_count(&db), 2);
        assert_eq!(Arc::strong_count(&hub), 1);
    };
    verify(&initial);
    assert_eq!(fs::read(&side).unwrap(), cache::encode(&initial).unwrap());
    assert!(!std::path::Path::new(&live).join("lt_hashes.json").exists());
    println!(
        "Height {} loaded Ea, Ec and Es with 92, 33 and 84 bytes. Three table handles released.",
        row.height
    );
    db.delete(&account).unwrap();
    db.put([b"Ec".as_slice(), &[5; 32]].concat(), [0xc4, 2, 0x60, 0x11])
        .unwrap();
    db.put(
        [b"Es".as_slice(), &[6; 52]].concat(),
        [vec![0xc4, 32], vec![7; 32]].concat(),
    )
    .unwrap();
    let updated = reference();
    assert_ne!(updated.accounts_hash, initial.accounts_hash);
    assert_ne!(updated.contracts_hash, initial.contracts_hash);
    assert_ne!(updated.storage_hash, initial.storage_hash);
    let canonical = fs::read(&side).unwrap();
    let mut padded = canonical.clone();
    padded.push(b' ');
    fs::write(&side, &padded).unwrap();
    verify(&initial);
    assert_eq!(fs::read(&side).unwrap(), canonical);
    println!(
        "Valid stale triple bypassed all three changed tables. Trailing space removed on writeback."
    );
    fs::write(&side, &canonical[..canonical.len() - 3]).unwrap();
    verify(&updated);
    assert_eq!(fs::read(&side).unwrap(), cache::encode(&updated).unwrap());
    fs::remove_file(&side).unwrap();
    fs::create_dir(&side).unwrap();
    verify(&updated);
    assert!(side.is_dir());
    println!(
        "Truncation rebuilt all three records. Failed read and write on a directory still returned a live database."
    );
    let held = load(hub.clone(), &row);
    evm_hub_release::release(hub);
    evm_hub_release::close(db);
    assert_eq!(Arc::strong_count(&held.hub), 1);
    assert_eq!(Arc::strong_count(&held.accounts.route.table.db), 4);
    assert!(held.accounts.route.table.db.get(b"Et").unwrap().is_some());
    drop(held);
    let reopened = OwnedHome::<true>::new(live).into_hub(None);
    assert_eq!(reopened.dbs[&EvmState].get(b"Et").unwrap().unwrap(), [0x80]);
    println!(
        "Last owner released the native lease. Same database reopened with its neighbor key intact."
    );
}
