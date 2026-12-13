#![forbid(unsafe_code)]
use chrono::NaiveDate;
use node115_base::daily_liner::DailyLiner;
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard::*};
use node115_rocksdb_checkpoint::{OwnedDatabase, OwnedHome};
use std::{collections::BTreeMap, hint::black_box, sync::Arc};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Table {
    prefix: Vec<u8>,
    db: Arc<OwnedDatabase>,
    kind: DbKind,
}
// The optional trees remain empty. N fixes a measured entry stride only.
struct Route<const N: usize> {
    table: Table,
    writer: Option<DailyLiner>,
    pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
}

use node115_rocksdb_checkpoint::NativeHub;
use std::{fs, mem::offset_of, path::Path};
fn now() -> chrono::NaiveDateTime {
    NaiveDate::from_ymd_opt(2026, 1, 1)
        .unwrap()
        .and_hms_opt(9, 0, 0)
        .unwrap()
}

fn route<const N: usize>(hub: &NativeHub, kind: DbKind, home: &str, aws: u8) -> Route<N> {
    let shard = match kind.shard_id() {
        1 => Rpc,
        2 => EvmState,
        _ => panic!("not an EVM route"),
    };
    let pending = kind.is_core_l1_tier().then(BTreeMap::new);
    let table = Table {
        prefix: kind.prefix_bytes().to_vec(),
        db: hub.dbs[&shard].clone(),
        kind,
    };
    let writer = kind
        .dhs_writer_name(aws)
        .map(|name| DailyLiner::open(home, &name, now, || 0).into_hourly(&now()));
    Route {
        table,
        writer,
        pending,
    }
}

fn check<const N: usize>(r: &Route<N>, kind: DbKind, db: &Arc<OwnedDatabase>) {
    assert_eq!(r.table.prefix, kind.prefix_bytes());
    assert_eq!(r.table.kind, kind);
    assert!(Arc::ptr_eq(&r.table.db, db));
    assert_eq!(r.pending.is_some(), kind.is_core_l1_tier());
}

fn rpc<const N: usize>(hub: &NativeHub, home: &str, kind: DbKind) {
    let db = &hub.dbs[&Rpc];
    let dir = format!("{home}/data/dhs/{kind:?}");
    let daily = format!("{dir}/20260101");
    let leaf = format!("{dir}/hourly/20260101/9");
    for disabled in [10, 19, 26, 32] {
        let r = route::<N>(hub, kind, home, disabled);
        check(&r, kind, db);
        assert!(r.writer.is_none());
    }
    assert!(!Path::new(&dir).exists());
    let r = route::<N>(hub, kind, home, 18);
    check(&r, kind, db);
    assert_eq!(r.writer.as_ref().unwrap().directory(), dir);
    assert_eq!(Arc::strong_count(db), 2);
    assert!(!Path::new(&daily).exists() && !Path::new(&leaf).exists());
    drop(black_box(r));
    assert_eq!(Arc::strong_count(db), 1);
    assert_eq!(fs::metadata(&leaf).unwrap().len(), 0);
    fs::write(&daily, b"retain").unwrap();
    fs::write(&leaf, b"existing\n").unwrap();
    let mut r = route::<N>(hub, kind, home, 27);
    let writer = r.writer.as_mut().unwrap();
    assert_eq!(writer.directory(), dir);
    writer.write_record(&now(), b"fixture\n");
    drop(r);
    assert_eq!(fs::read(&leaf).unwrap(), b"existing\nfixture\n");
    assert_eq!(fs::read(&daily).unwrap(), b"retain");
    println!("{kind:?} disabled boundaries, empty hourly release, append and name reuse passed");
}

fn main() {
    let home = std::env::args().nth(1).unwrap();
    assert_eq!(size_of::<Route<5>>(), 248);
    assert_eq!(
        [
            offset_of!(Route<5>, pending),
            offset_of!(Route<5>, table),
            offset_of!(Route<5>, writer)
        ],
        [0, 32, 72]
    );
    assert_eq!(size_of::<DailyLiner>(), 176);
    black_box(std::ptr::drop_in_place::<DailyLiner> as *const ());
    use DbKind::*;
    let evm = OwnedHome::<true>::new(format!("{home}/evm")).into_hub(None);
    let db = evm.dbs[&EvmState].clone();
    let a = route::<5>(&evm, EvmStateAccounts, &home, 0);
    let b = route::<8>(&evm, EvmStateContracts, &home, 0);
    let c = route::<14>(&evm, EvmStateStorage, &home, 0);
    check(&a, EvmStateAccounts, &db);
    check(&b, EvmStateContracts, &db);
    check(&c, EvmStateStorage, &db);
    assert!(a.writer.is_none() && b.writer.is_none() && c.writer.is_none());
    assert_eq!(Arc::strong_count(&db), 5);
    drop(black_box((a, b, c)));
    assert_eq!(Arc::strong_count(&db), 2);
    evm_hub_release::release(evm);
    evm_hub_release::close(db);
    let core = OwnedHome::<false>::new(format!("{home}/core")).into_hub(None);
    let explorer = route::<8>(&core, ExplorerUserTxs, &home, 0);
    assert!(explorer.writer.is_none());
    drop(explorer);
    assert!(!Path::new(&format!("{home}/data")).exists());
    println!("Accounts, contracts, storage and explorer released without a writer.");
    rpc::<8>(&core, &home, EvmTxs);
    rpc::<8>(&core, &home, EvmBlockNumbers);
    rpc::<4>(&core, &home, EvmBlocks);
    let r = route::<4>(&core, EvmBlocks, &home, 0);
    let leaf = format!("{home}/data/dhs/EvmBlocks/hourly/20260101/9");
    fs::remove_file(&leaf).unwrap();
    fs::create_dir(&leaf).unwrap();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(r))).is_err());
    assert_eq!(Arc::strong_count(&core.dbs[&Rpc]), 1);
    fs::remove_dir(&leaf).unwrap();
    drop(route::<4>(&core, EvmBlocks, &home, 0));
    assert_eq!(fs::metadata(&leaf).unwrap().len(), 0);
    println!("Open-on-release panic freed the database reference and stream name. Retry passed.");
}
