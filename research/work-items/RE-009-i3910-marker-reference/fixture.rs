#![forbid(unsafe_code)]
#[path = "db/src/db_hub.rs"]
mod db_hub;
#[path = "db/src/rocks_db.rs"]
mod rocks_db;
use db_hub::{
    checkpoint_dir, checkpoint_evm, checkpoint_shard, read_marker, write_marker, DbHub, Home,
};
use node115_db::rocks_db::RocksDbShard::*;
use node115_rocksdb_checkpoint::{properties, Databases, OwnedHome, PROPERTY_NAMES};
use rocks_db::create_checkpoint;
use rocksdb::{Options, DB};
use std::{fs, hint::black_box, path::Path, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn run() {
    // The shell helper uses the first argument as its staging base.
    let root = std::env::args().nth(1).unwrap();
    fs::create_dir(&root).unwrap();
    let live = format!("{root}/live");
    fs::create_dir(&live).unwrap();
    let owner = OwnedHome::<true>::new(live);
    let db = Arc::new(owner.open(EvmState, None));
    let hub = DbHub {
        home: Home(format!("{root}/out")),
        dbs: Databases::from([(EvmState, db.clone())]),
    };
    db.put(b"probe", b"before").unwrap();
    let height = black_box(37);
    let dest = checkpoint_dir(&hub.home, height);
    assert_eq!(dest, format!("{root}/out/checkpoint/37"));
    assert_eq!(Path::new(&dest), hub.home.path(height));
    let path = format!("{dest}/EvmState");
    fs::create_dir_all(&path).unwrap();
    fs::write(format!("{path}/stale"), b"old").unwrap();
    let values = properties(&hub.dbs, &PROPERTY_NAMES);
    assert!(values[&EvmState]
        .values()
        .all(|v| v.as_ref().unwrap().parse::<u64>().is_ok()));
    let result = checkpoint_evm(&hub, height);
    assert_eq!(result, (dest.clone(), true));
    assert!(!Path::new(&format!("{path}/stale")).exists());
    let done = format!("{dest}/CHECKPOINT_COMPLETE_EVMSTATE");
    assert_eq!(
        EvmState.checkpoint_complete_marker_path(Path::new(&dest)),
        Path::new(&done)
    );
    assert_eq!(fs::metadata(&done).unwrap().len(), 0);
    db.put(b"probe", b"after").unwrap();
    fs::write(&done, b"retained").unwrap();
    assert_eq!(checkpoint_evm(&hub, height), (dest.clone(), false));
    assert_eq!(read_marker(&done).unwrap(), b"retained");
    let read = || {
        DB::open_for_read_only(&Options::default(), &path, false)
            .unwrap()
            .get(b"probe")
            .unwrap()
            .unwrap()
    };
    assert_eq!(read(), b"before");
    checkpoint_shard(&hub, &dest, black_box(EvmState));
    assert_eq!(read(), b"after");
    for shard in [Exchange, Rpc, EvmState] {
        write_marker(black_box(shard), &dest);
        assert!(shard
            .checkpoint_complete_marker_path(Path::new(&dest))
            .is_file());
    }
    assert_eq!(read_marker(&done).unwrap(), b"retained");
    base::fu::touch(black_box(&done)).unwrap();
    assert_eq!(read_marker(&done).unwrap(), b"retained");
    let direct = format!("{root}/direct");
    base::fu::write_bytes_to_file(black_box(b"check"), &direct).unwrap();
    assert_eq!(fs::read(direct).unwrap(), b"check");
    // Compare the maintained offline checkpoint adapter against the probe.
    let home = node115_db::db_home::DbHome::new(Path::new(&hub.home.0)).unwrap();
    let skip = node115_rocksdb_checkpoint::checkpoint_evm(&hub.dbs, &home, height, |_| {
        panic!("reads after marker")
    })
    .unwrap();
    assert!(skip.marker.is_none());
    let next = node115_rocksdb_checkpoint::checkpoint_evm(&hub.dbs, &home, height + 1, |stats| {
        assert_eq!(stats[&EvmState].len(), PROPERTY_NAMES.len())
    })
    .unwrap();
    next.marker.unwrap().unwrap();
    assert_eq!(next.directory, hub.home.path(height + 1));
    let archived =
        DB::open_for_read_only(&Options::default(), next.directory.join("EvmState"), false)
            .unwrap();
    assert_eq!(archived.get(b"probe").unwrap().unwrap(), b"after");
    assert_eq!(
        checkpoint_evm(&hub, height + 1),
        (next.directory.to_str().unwrap().into(), false)
    );
    let extra = format!("{root}/extra");
    let error = read_marker(&extra).unwrap_err();
    assert!(error
        .to_string()
        .starts_with(&format!("read_marker {extra}: ")));
    create_checkpoint(&db, &extra).unwrap();
    base::fu::remove_dir_if_dir(&extra);
    assert!(!Path::new(&extra).exists());
    fs::write(&extra, b"collision").unwrap();
    let error = base::fu::ensure_dirs(&format!("{extra}/child")).unwrap_err();
    assert!(error
        .to_string()
        .starts_with(&format!("ensure_dirs {extra}: ")));
    assert!(create_checkpoint(&db, &extra).is_err());
    assert_eq!(fs::read(&extra).unwrap(), b"collision");
    println!("PASS native stale replacement, three property reads, retained marker, skipped copy, direct copy, three shard markers, production cross-read and two file collisions");
}
