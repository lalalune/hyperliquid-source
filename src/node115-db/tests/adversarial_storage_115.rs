//! Adversarial, corruption, and boundary tests for `node115-db` (Issue #3910)
//! bound to Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_db::block_reader::{
    BlockReadError, BlockingBlockQueryError, IndexedBlockReader, OfflineBlockReader,
    SingleRunBlockQuery,
};
use node115_db::db_home::{DbHome, DbHomeError, LoadLatestCheckpointError, validate_db_home_path};
use node115_db::rocks_db::{
    BlockHandle, CORE_BLOCK_SIZE, CORE_DEFAULT_CACHE_BYTES, DbWriteBatchOp, EVM_BLOCK_SIZE,
    EVM_DEFAULT_CACHE_BYTES, PersistentShardKvStore, RocksDbShard, RocksDbTooLargeError,
    TCP_ROCKSDB_MAX_BYTES, WRITE_BUFFER_BYTES, encode, validate_owned_db_dir,
    validate_tcp_rocksdb_size,
};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hl115-adv-storage-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn tcp_rocksdb_size_ceiling_matches_shift_11_threshold_exactly() {
    // Node #115 0x5a69415..0x5a6941f: `(size >> 11) > 0x2e90edc` <=> `size >= 100_000_000_000`.
    assert_eq!((0x02e9_0edcu64 << 11) | 0x7ff, TCP_ROCKSDB_MAX_BYTES - 1);
    assert_eq!(validate_tcp_rocksdb_size(0), Ok(()));
    assert_eq!(validate_tcp_rocksdb_size(TCP_ROCKSDB_MAX_BYTES - 1), Ok(()));
    assert_eq!(
        validate_tcp_rocksdb_size(TCP_ROCKSDB_MAX_BYTES),
        Err(RocksDbTooLargeError {
            size_bytes: TCP_ROCKSDB_MAX_BYTES,
            limit_bytes: TCP_ROCKSDB_MAX_BYTES,
        })
    );
    assert_eq!(
        validate_tcp_rocksdb_size(u64::MAX),
        Err(RocksDbTooLargeError {
            size_bytes: u64::MAX,
            limit_bytes: TCP_ROCKSDB_MAX_BYTES,
        })
    );
}

#[test]
fn shard_profiles_and_path_guards_enforce_node115_constants() {
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        let p = shard.profile();
        assert_eq!(p.default_cache_bytes, CORE_DEFAULT_CACHE_BYTES);
        assert_eq!(p.block_size_bytes, CORE_BLOCK_SIZE);
        assert_eq!(p.write_buffer_bytes, WRITE_BUFFER_BYTES);
        assert!(p.create_if_missing);
        assert!(!p.multi_column_family);
    }
    let evm = RocksDbShard::EvmState.profile();
    assert_eq!(evm.default_cache_bytes, EVM_DEFAULT_CACHE_BYTES);
    assert_eq!(evm.block_size_bytes, EVM_BLOCK_SIZE);
    assert_eq!(evm.write_buffer_bytes, WRITE_BUFFER_BYTES);

    // Forbidden shard names in DbHome root are rejected in native check order.
    assert!(matches!(
        validate_db_home_path(std::path::Path::new("/data/Exchange/live")),
        Err(DbHomeError::ContainsDbBundle {
            shard: RocksDbShard::Exchange,
            ..
        })
    ));
    assert!(matches!(
        validate_db_home_path(std::path::Path::new("/data/Rpc/live")),
        Err(DbHomeError::ContainsDbBundle {
            shard: RocksDbShard::Rpc,
            ..
        })
    ));
    assert!(matches!(
        validate_db_home_path(std::path::Path::new("/data/EvmState/live")),
        Err(DbHomeError::ContainsDbBundle {
            shard: RocksDbShard::EvmState,
            ..
        })
    ));

    // OwnedDbDir rejects any path containing "checkpoint" (0x16961b0).
    assert!(validate_owned_db_dir("/data/live/db").is_ok());
    let err = validate_owned_db_dir("/data/checkpoint/100").unwrap_err();
    assert_eq!(err.to_string(), "OwnedDbDir invalid dir /data/checkpoint/100");
}

#[test]
fn persistent_shard_kv_rejects_corrupt_magic_truncated_and_trailing_bytes() {
    let root = fresh_temp_dir("kv-corrupt");

    // 1. Corrupt magic.
    let ex_dir = root.join("Exchange");
    fs::create_dir_all(&ex_dir).unwrap();
    fs::write(
        ex_dir.join("default.kv"),
        b"BADMAGIC\x00\x00\x00\x00\x00\x00\x00\x00",
    )
    .unwrap();
    let err = PersistentShardKvStore::open(&root, RocksDbShard::Exchange).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 2. Truncated entry header (claims 1 entry, zero header bytes follow).
    let mut trunc_hdr = b"HL115KV1".to_vec();
    trunc_hdr.extend_from_slice(&1u64.to_le_bytes());
    fs::write(ex_dir.join("default.kv"), &trunc_hdr).unwrap();
    let err = PersistentShardKvStore::open(&root, RocksDbShard::Exchange).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 3. Adversarial huge count (u64::MAX) fails cleanly with UnexpectedEof (no OOM).
    let mut huge_cnt = b"HL115KV1".to_vec();
    huge_cnt.extend_from_slice(&u64::MAX.to_le_bytes());
    fs::write(ex_dir.join("default.kv"), &huge_cnt).unwrap();
    let err = PersistentShardKvStore::open(&root, RocksDbShard::Exchange).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 4. Truncated body (klen=4, vlen=4, only 5 bytes present).
    let mut trunc_body = b"HL115KV1".to_vec();
    trunc_body.extend_from_slice(&1u64.to_le_bytes());
    trunc_body.extend_from_slice(&4u32.to_le_bytes());
    trunc_body.extend_from_slice(&4u32.to_le_bytes());
    trunc_body.extend_from_slice(b"12345");
    fs::write(ex_dir.join("default.kv"), &trunc_body).unwrap();
    let err = PersistentShardKvStore::open(&root, RocksDbShard::Exchange).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 5. Trailing garbage byte after valid 0-entry snapshot.
    let mut trailing = b"HL115KV1".to_vec();
    trailing.extend_from_slice(&0u64.to_le_bytes());
    trailing.push(0x99);
    fs::write(ex_dir.join("default.kv"), &trailing).unwrap();
    let err = PersistentShardKvStore::open(&root, RocksDbShard::Exchange).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn persistent_shard_kv_write_batch_unknown_cf_is_atomic_and_reopen_preserves_state() {
    let root = fresh_temp_dir("kv-batch");
    let mut store = PersistentShardKvStore::open(&root, RocksDbShard::EvmState).unwrap();
    store
        .put("default", b"k1".to_vec(), b"v1".to_vec())
        .unwrap();

    // Mixed valid + unknown column family must reject BEFORE mutating `default`.
    let err = store
        .write_batch(&[
            DbWriteBatchOp::Put {
                cf: "default".into(),
                key: b"k2".to_vec(),
                value: b"v2".to_vec(),
            },
            DbWriteBatchOp::Put {
                cf: "nonexistent_cf".into(),
                key: b"k3".to_vec(),
                value: b"v3".to_vec(),
            },
        ])
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(store.get("default", b"k1"), Some(&b"v1"[..]));
    assert_eq!(store.get("default", b"k2"), None);

    // Valid batch + delete + checkpoint + reopen round-trip.
    store
        .write_batch(&[
            DbWriteBatchOp::Put {
                cf: "default".into(),
                key: b"k2".to_vec(),
                value: b"v2".to_vec(),
            },
            DbWriteBatchOp::Delete {
                cf: "default".into(),
                key: b"k1".to_vec(),
            },
        ])
        .unwrap();

    let reopened = PersistentShardKvStore::open(&root, RocksDbShard::EvmState).unwrap();
    assert_eq!(reopened.get("default", b"k1"), None);
    assert_eq!(reopened.get("default", b"k2"), Some(&b"v2"[..]));
    assert_eq!(reopened.len_in_cf("default"), 1);

    // Checkpoint publication writes CHECKPOINT_COMPLETE and CHECKPOINT_COMPLETE_EVMSTATE.
    let ckpt_root = root.join("ckpt-500");
    let shard_ckpt = reopened.create_checkpoint(&ckpt_root).unwrap();
    assert!(shard_ckpt.join("default.kv").is_file());
    assert!(ckpt_root.join("CHECKPOINT_COMPLETE").is_file());
    assert!(ckpt_root.join("CHECKPOINT_COMPLETE_EVMSTATE").is_file());

    // Reopening from the published checkpoint yields identical state.
    let from_ckpt = PersistentShardKvStore::open(&ckpt_root, RocksDbShard::EvmState).unwrap();
    assert_eq!(from_ckpt.get("default", b"k2"), Some(&b"v2"[..]));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn db_home_skips_incomplete_and_non_numeric_checkpoints_and_picks_highest_complete() {
    let root = fresh_temp_dir("dbhome-scan");
    let home = DbHome::new(&root).unwrap();

    // Missing checkpoint outer dir -> OuterDirDoesNotExist.
    assert!(matches!(
        home.load_latest_checkpoint(None),
        Err(LoadLatestCheckpointError::OuterDirDoesNotExist { .. })
    ));

    let ckpt_dir = home.checkpoint_subdir();
    fs::create_dir_all(&ckpt_dir).unwrap();
    // Non-numeric / garbage entries only -> NoCheckpointsToLoad.
    fs::create_dir_all(ckpt_dir.join("not-a-height")).unwrap();
    fs::create_dir_all(ckpt_dir.join("999999999999999999999999999")).unwrap();
    assert!(matches!(
        home.load_latest_checkpoint(None),
        Err(LoadLatestCheckpointError::NoCheckpointsToLoad { .. })
    ));

    // Higher incomplete height (200) must NOT override completed lower height (100).
    let h100 = home.checkpoint_dir_for_height(100);
    let h200 = home.checkpoint_dir_for_height(200);
    fs::create_dir_all(h100.join("EvmState")).unwrap();
    fs::create_dir_all(h200.join("EvmState")).unwrap();
    fs::write(h100.join("CHECKPOINT_COMPLETE"), b"").unwrap();
    fs::write(h100.join("payload.bin"), b"ok").unwrap();
    // h200 intentionally lacks CHECKPOINT_COMPLETE.

    let latest = home.load_latest_checkpoint(Some("EvmState")).unwrap();
    assert_eq!(latest.height, 100);

    let with_file = home
        .load_latest_checkpoint_with_payload_file("payload.bin")
        .unwrap();
    assert_eq!(with_file.height, 100);

    // Requiring a missing payload file rejects cleanly.
    assert!(matches!(
        home.load_latest_checkpoint_with_payload_file("missing.bin"),
        Err(LoadLatestCheckpointError::UnableToLoadAnyCurrentCheckpoint { .. })
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn latest_checkpoint_does_not_skip_newest_complete_row_for_missing_payload() {
    let root = fresh_temp_dir("dbhome-latest-payload-gate");
    let home = DbHome::new(&root).unwrap();
    let older = home.checkpoint_dir_for_height(100);
    let newest = home.checkpoint_dir_for_height(200);
    for path in [&older, &newest] {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join("CHECKPOINT_COMPLETE"), b"").unwrap();
    }
    fs::write(older.join("checkpoint.bin"), b"older payload").unwrap();

    let selected = home.load_latest_checkpoint_with_payload_file("checkpoint.bin");
    assert!(
        matches!(
            selected,
            Err(LoadLatestCheckpointError::UnableToLoadAnyCurrentCheckpoint { .. })
        ),
        "the newest marker-complete row must reach payload validation: {selected:?}",
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn offline_and_indexed_block_reader_bounds_and_single_run_guard() {
    let backing = b"0123456789abcdef";
    let reader = OfflineBlockReader::new(backing);

    // Valid encoded BlockHandle slice + remaining handle bytes.
    let mut handle_wire = encode(BlockHandle { offset: 4, size: 6 });
    handle_wire.push(0xee);
    let (h, slice, rem) = reader.read_encoded_handle(&handle_wire).unwrap();
    assert_eq!(h, BlockHandle { offset: 4, size: 6 });
    assert_eq!(slice, b"456789");
    assert_eq!(rem, &[0xee]);

    // Out-of-bounds and u64::MAX overflow handles reject cleanly.
    assert!(matches!(
        reader.read_handle(BlockHandle { offset: 12, size: 5 }),
        Err(BlockReadError::OutOfBounds { .. })
    ));
    assert!(matches!(
        reader.read_handle(BlockHandle {
            offset: u64::MAX,
            size: 1
        }),
        Err(BlockReadError::OutOfBounds { .. })
    ));
    // Truncated varint handle rejects with BadHandle.
    assert!(matches!(
        reader.read_encoded_handle(&[0x80]),
        Err(BlockReadError::BadHandle(_))
    ));

    // IndexedBlockReader inverted range returns empty; SingleRunBlockQuery rejects second poll.
    let mut idx = IndexedBlockReader::new();
    idx.insert_block(10, b"b10".to_vec());
    idx.insert_block(12, b"b12".to_vec());
    assert!(idx.range_query_inclusive(15, 10).is_empty());
    assert_eq!(idx.range_query_inclusive(10, 12).len(), 2);

    let mut q = SingleRunBlockQuery::new(10);
    assert_eq!(q.run_once(&idx), Ok(Some(&b"b10"[..])));
    assert_eq!(
        q.run_once(&idx),
        Err(BlockingBlockQueryError::AlreadyPolled)
    );
}
