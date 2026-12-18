#![cfg(feature = "archive-index")]
#![forbid(unsafe_code)]

#[path = "support/admission.rs"]
mod fixture;
use node115_archive_block::{
    EvmBlockWire,
    index::{ArchiveIndex, EvmTxLookup},
};
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::{NativeHub, OwnedHome};
use std::{fs, sync::Arc};

#[test]
fn hash_lookups_and_height_reader_hold_independent_leases() {
    let root = std::env::temp_dir().join(format!("hash115-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("data").into_os_string().into_string().unwrap();
    let hub = OwnedHome::<false>::new(path.clone()).into_hub(Some(0));
    assert!(
        ArchiveIndex::new(&NativeHub {
            home: path,
            dbs: Default::default()
        })
        .is_none()
    );
    let db = &hub.dbs[&RocksDbShard::Rpc];
    let weak = Arc::downgrade(db);
    let tx_hash = [0; 32];
    let block_hash = [255; 32];
    let tx = DbKind::EvmTxs.prefixed_key(&tx_hash);
    let number = DbKind::EvmBlockNumbers.prefixed_key(&block_hash);
    let block = DbKind::EvmBlocks.prefixed_key(&12u64.to_be_bytes());
    db.put(tx, [0x92, 12, 3]).unwrap();
    db.put(number, [12]).unwrap();
    db.put(block, fixture::empty_archive(12)).unwrap();
    let readers = ArchiveIndex::new(&hub).unwrap();
    drop(hub);
    assert_eq!(weak.strong_count(), 3);
    assert_eq!(readers.transaction(&block_hash), None);
    assert_eq!(readers.block_number(&tx_hash), None);
    let entry = readers.transaction(&tx_hash).unwrap();
    assert_eq!(
        entry,
        EvmTxLookup {
            block_number: 12,
            index: 3
        }
    );
    assert_eq!(readers.block_number(&block_hash), Some(entry.block_number));
    let blocks = readers.block_reader();
    drop(readers);
    assert_eq!(weak.strong_count(), 1);
    let EvmBlockWire::Reth115(value) = blocks.block(entry.block_number).unwrap().block;
    assert_eq!(value.header().number, 12);
    drop(blocks);
    assert_eq!(weak.strong_count(), 0);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn u64_lookup_rejects_malformed_values_and_survives_reopen() {
    let root = std::env::temp_dir().join(format!("hash115-u64-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("data").into_os_string().into_string().unwrap();
    let hub = OwnedHome::<false>::new(path.clone()).into_hub(Some(0));
    let db = &hub.dbs[&RocksDbShard::Rpc];
    let zero = [0x11; 32];
    let maximum = [0x22; 32];
    let invalid = [0x33; 32];
    let truncated = [0x44; 32];
    let wrong_type = [0x55; 32];
    db.put(DbKind::EvmBlockNumbers.prefixed_key(&zero), [0])
        .unwrap();
    db.put(
        DbKind::EvmBlockNumbers.prefixed_key(&maximum),
        [0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    )
    .unwrap();
    db.put(DbKind::EvmBlockNumbers.prefixed_key(&invalid), [0xc1])
        .unwrap();
    db.put(
        DbKind::EvmBlockNumbers.prefixed_key(&truncated),
        [0xcf, 1, 2],
    )
    .unwrap();
    db.put(
        DbKind::EvmBlockNumbers.prefixed_key(&wrong_type),
        [0xa1, 0x78],
    )
    .unwrap();
    let readers = ArchiveIndex::new(&hub).unwrap();
    assert_eq!(readers.block_number(&zero), Some(0));
    assert_eq!(readers.block_number(&maximum), Some(u64::MAX));
    assert_eq!(readers.block_number(&invalid), None);
    assert_eq!(readers.block_number(&truncated), None);
    assert_eq!(readers.block_number(&wrong_type), None);
    assert_eq!(readers.block_number(&[0x66; 32]), None);
    drop(readers);
    drop(hub);

    let reopened = OwnedHome::<false>::new(path).into_hub(Some(0));
    let readers = ArchiveIndex::new(&reopened).unwrap();
    assert_eq!(readers.block_number(&zero), Some(0));
    assert_eq!(readers.block_number(&maximum), Some(u64::MAX));
    assert_eq!(readers.block_number(&invalid), None);
    drop(readers);
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}
