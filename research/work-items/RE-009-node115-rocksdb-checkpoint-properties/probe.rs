#![forbid(unsafe_code)]
use node115_db::{
    db_home::{CheckpointMode, DbHome},
    db_hub::DbKind,
    rocks_db::RocksDbShard::{self, EvmState},
};
use node115_rocksdb_checkpoint::{Databases, PROPERTY_NAMES, checkpoint_evm, open_all, properties};
use rocksdb::{DB, Options};
use std::{fs, path::PathBuf};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&root).unwrap();
    let live = DbHome::new(&root.join("live")).unwrap();
    fs::create_dir(live.root()).unwrap();
    let dest = DbHome::new(&root.join("snapshots")).unwrap();
    let dbs = open_all(&live);
    let names = ["absent", "bad\0name", PROPERTY_NAMES[1]];
    assert!(properties(&Databases::new(), &names).is_empty());
    let invalid = properties(&dbs, &names);
    let stats = properties(&dbs, &PROPERTY_NAMES);
    for (k, db) in &dbs {
        assert!(db.property_value(names[1]).is_err());
        assert!(db.property_value(names[0]).unwrap().is_none());
        let values = &invalid[k];
        assert_eq!(values.len(), 3);
        assert_eq!(values[names[0]], None);
        assert_eq!(values[names[1]], None);
        assert!(values[names[2]].is_some());
        for name in PROPERTY_NAMES {
            assert!(stats[k][name].as_ref().unwrap().parse::<u64>().is_ok());
        }
        println!("{k:?} returned three metrics and two absent entries");
    }
    let evm = &dbs[&EvmState];
    let keys = [
        DbKind::EvmStateAccounts,
        DbKind::EvmStateContracts,
        DbKind::EvmStateStorage,
    ]
    .map(|kind| kind.prefixed_key(b"key"));
    assert_eq!(keys, [b"Eakey", b"Eckey", b"Eskey"].map(|k| k.to_vec()));
    assert_eq!(
        DB::list_cf(&Options::default(), evm.path()).unwrap(),
        ["default"]
    );
    for (i, key) in keys.iter().enumerate() {
        evm.put(key, [i as u8]).unwrap();
    }
    let dir = dest.checkpoint_dir_for_height(37);
    let path = dir.join("EvmState");
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("stale"), b"old").unwrap();
    let mut seen = false;
    let snapshot = checkpoint_evm(&dbs, &dest, 37, |stats| {
        assert!(path.join("stale").is_file());
        assert_eq!(stats.len(), 3);
        assert!(stats.values().all(|props| props.len() == 3));
        seen = true;
    })
    .unwrap();
    assert!(seen);
    snapshot.marker.unwrap().unwrap();
    assert_eq!(snapshot.directory, dir);
    assert!(!path.join("stale").exists());
    assert_eq!(
        fs::read(dir.join("CHECKPOINT_COMPLETE_EVMSTATE")).unwrap(),
        b""
    );
    assert!(!dir.join("CHECKPOINT_COMPLETE").exists());
    assert_eq!(dest.find_checkpoint_at(37).unwrap().path, dir);
    for key in &keys {
        evm.put(key, [0xff]).unwrap();
    }
    let retry = checkpoint_evm(&dbs, &dest, 37, |_| panic!("unexpected reads")).unwrap();
    assert!(retry.marker.is_none());
    let restored = DbHome::new(&root.join("restored")).unwrap();
    let row = dest.find_checkpoint_at(37).unwrap();
    let writes = restored
        .restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, |mut command| {
            let result = command.output()?;
            assert!(result.status.success(), "{:?}", result.stderr);
            Ok(())
        })
        .unwrap();
    writes.marker.unwrap().unwrap();
    writes.height.unwrap();
    assert_eq!(
        fs::read(restored.root().join("cp_checkpoint_height")).unwrap(),
        b"37"
    );
    let copy = restored.find_checkpoint_at(37).unwrap();
    for candidate in [path, restored.evm_state_dir(), copy.path.join("EvmState")] {
        assert_eq!(
            DB::list_cf(&Options::default(), &candidate).unwrap(),
            ["default"]
        );
        let reader = DB::open_for_read_only(&Options::default(), &candidate, false).unwrap();
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(reader.get(key).unwrap().unwrap(), [i as u8]);
            assert_eq!(evm.get(key).unwrap().unwrap(), [0xff]);
        }
    }
    println!("three EVM prefixes in default survived live changes and a skipped retry");
    println!("the checkpoint and both restored copies retained the original values at height 37");
    let missing = checkpoint_evm(&Databases::new(), &dest, 38, |stats| {
        assert!(stats.is_empty())
    });
    assert!(missing.is_err());
    assert!(dest.find_checkpoint_at(38).is_none());
    let bad =
        RocksDbShard::EvmState.checkpoint_complete_marker_path(&dest.checkpoint_dir_for_height(39));
    fs::create_dir_all(&bad).unwrap();
    // 2026-12-17: 0x1692e90 publishes through 0x1505a50. A directory is not a
    // regular file, so the staged empty file is moved into it with success.
    let result = checkpoint_evm(&dbs, &dest, 39, |_| {}).unwrap();
    result.marker.unwrap().unwrap();
    let moved = fs::read_dir(&bad)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(moved.len(), 1);
    assert_eq!(fs::read(&moved[0]).unwrap(), b"");
    assert!(dest.find_checkpoint_at(39).is_none());
    assert!(
        dest.checkpoint_dir_for_height(39)
            .join("EvmState/CURRENT")
            .is_file()
    );
    let file = dest.checkpoint_dir_for_height(40).join("EvmState");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, b"collision").unwrap();
    assert!(checkpoint_evm(&dbs, &dest, 40, |_| {}).is_err());
    assert_eq!(fs::read(file).unwrap(), b"collision");
    assert!(dest.find_checkpoint_at(40).is_none());
    println!(
        "missing shard, directory at the marker and checkpoint creation failure distinguished"
    );
}
