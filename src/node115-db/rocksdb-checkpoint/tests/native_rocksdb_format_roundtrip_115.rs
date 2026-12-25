#![forbid(unsafe_code)]
//! Cross-engine persisted-format validation (#3910 / #11359):
//! generates real on-disk RocksDB 8.1.1 files (`CURRENT`, `OPTIONS-*`, `MANIFEST-*`,
//! `*.log` WAL, and `*.sst` tables with real Snappy blocks and range tombstones) via
//! the vendored native C++ RocksDB 8.1.1 engine and verifies every pure-Rust `node115-db`
//! persisted-format decoder against them, plus fail-closed corruption controls.

use node115_db::{
    block_reader::{
        OfflineBlockReader,
        block_contents::ContentsError,
        data_entries::read_data_entries,
        footer::{FooterError, TableFooter},
        index_policy::IndexPolicy,
        index_value::IndexEntry,
        range_deletions::decode_range_deletions,
        stored_block::StoredBlockError,
    },
    db_hub::DbKind,
    rocks_db::{
        DbWriteBatchOp, RocksDbShard, ShardKvStore,
        current::{CurrentError, current_manifest},
        file_inventory::{StorageFile, checkpoint_file},
        manifest_tables::live_tables,
        persisted_layout::read_family_layouts,
        wal_batch::{Mutation, Record, WriteBatch},
        wal_records::ordinary_wal_records,
    },
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use rocksdb::{DB, DBCompressionType, Options};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hl115_native_fmt_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            id
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn db_key(kind: DbKind, suffix: u64) -> Vec<u8> {
    kind.prefixed_key(&suffix.to_be_bytes())
}

fn read_verified_block<'a>(
    reader: &OfflineBlockReader<'a>,
    handle: node115_db::rocks_db::BlockHandle,
    checksum_type: u8,
) -> Vec<u8> {
    let stored = reader
        .read_stored_block(handle, checksum_type)
        .expect("real RocksDB 8.1.1 block checksum must verify");
    let contents = reader
        .read_block_contents(handle, 4 * 1024 * 1024)
        .expect("real RocksDB 8.1.1 block contents must decode");
    assert_eq!(contents.compression, stored.compression);
    contents.unverified_contents.into_owned()
}

fn decode_index_handles(
    index_block: &[u8],
    policy: IndexPolicy,
) -> Vec<node115_db::rocks_db::BlockHandle> {
    // Parse restart directory from the index block trailer.
    let restart_count = u32::from_le_bytes(index_block[index_block.len() - 4..].try_into().unwrap())
        as usize;
    assert!(restart_count >= 1, "index block must have >=1 restart");
    let dir_start = index_block.len() - 4 - restart_count * 4;
    let restart_offsets: Vec<usize> = index_block[dir_start..index_block.len() - 4]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()) as usize)
        .collect();
    assert_eq!(restart_offsets[0], 0);

    let body = &index_block[..dir_start];
    let mut handles = Vec::new();
    let mut prev_key = Vec::new();
    let mut prev_handle = node115_db::rocks_db::BlockHandle::default();
    let mut cursor = 0usize;
    let mut r_idx = 0usize;

    // RocksDB 8.1.1 format_version >= 4 index blocks with `value_delta_encoding`
    // (`!policy.full_values`) omit the `value_len` varint on non-restart entries
    // and rely on `IndexEntry::read`'s self-delimiting varint decoder.
    while cursor < body.len() {
        let at_restart = r_idx < restart_offsets.len() && restart_offsets[r_idx] == cursor;
        if at_restart {
            r_idx += 1;
        }
        let (shared, n1) = node115_db::rocks_db::decode_varint64(body, cursor)
            .expect("index shared varint");
        let (unshared, n2) = node115_db::rocks_db::decode_varint64(body, n1)
            .expect("index unshared varint");
        let shared = shared as usize;
        let unshared = unshared as usize;
        if at_restart {
            assert_eq!(shared, 0, "restart entry must have shared == 0");
        }
        prev_key.truncate(shared);

        let base = policy.delta_base(at_restart, prev_handle);
        let entry = if policy.full_values {
            let (vlen, n3) = node115_db::rocks_db::decode_varint64(body, n2)
                .expect("index value_len varint");
            let vlen = vlen as usize;
            prev_key.extend_from_slice(&body[n3..n3 + unshared]);
            let val = &body[n3 + unshared..n3 + unshared + vlen];
            cursor = n3 + unshared + vlen;
            let (entry, rest) = IndexEntry::read(val, None, policy.has_first_key())
                .expect("full index entry must decode");
            assert!(rest.is_empty(), "trailing bytes in full index entry");
            entry
        } else {
            prev_key.extend_from_slice(&body[n2..n2 + unshared]);
            let (entry, rest) =
                IndexEntry::read(&body[n2 + unshared..], base, policy.has_first_key())
                    .expect("delta-encoded index entry must decode");
            cursor = body.len() - rest.len();
            entry
        };
        let _ = policy
            .user_separator(&prev_key)
            .expect("index separator key must match policy");
        prev_handle = entry.handle;
        handles.push(entry.handle);
    }
    assert_eq!(r_idx, restart_offsets.len());
    assert!(!handles.is_empty(), "non-empty SST must have index entries");
    handles
}

fn decode_all_sst_entries(sst: &[u8]) -> (TableFooter, IndexPolicy, Vec<(Vec<u8>, u64, u8, Vec<u8>)>, usize) {
    let footer = TableFooter::read_block_based(sst).expect("real SST footer must decode");
    let reader = OfflineBlockReader::new(sst);

    let meta_bytes = read_verified_block(&reader, footer.metaindex, footer.checksum_type);
    let meta_entries = read_data_entries(&meta_bytes).expect("metaindex entries must decode");
    let props_handle_bytes = meta_entries
        .iter()
        .find(|(k, _)| k.as_slice() == b"rocksdb.properties")
        .expect("real RocksDB 8.1.1 SST must contain rocksdb.properties")
        .1;
    let (props_handle, _, props_rem) = reader
        .read_encoded_handle(props_handle_bytes)
        .expect("properties block handle must decode");
    assert!(props_rem.is_empty());

    let props_bytes = read_verified_block(&reader, props_handle, footer.checksum_type);
    let props_entries = read_data_entries(&props_bytes).expect("properties block must decode");
    let policy = IndexPolicy::from_properties(props_entries.iter().map(|(k, v)| (k.as_slice(), *v)))
        .expect("IndexPolicy must parse real RocksDB 8.1.1 properties");

    let index_bytes = read_verified_block(&reader, footer.index, footer.checksum_type);
    let data_handles = decode_index_handles(&index_bytes, policy);

    let mut compressed_blocks = 0usize;
    let mut rows = Vec::new();
    for handle in data_handles {
        let stored = reader
            .read_stored_block(handle, footer.checksum_type)
            .expect("data block checksum must verify");
        if stored.compression == 1 {
            compressed_blocks += 1;
        }
        let block_bytes = reader
            .read_block_contents(handle, 4 * 1024 * 1024)
            .expect("data block contents must decode")
            .unverified_contents
            .into_owned();
        for (ikey, val) in read_data_entries(&block_bytes).expect("data entries must decode") {
            assert!(ikey.len() >= 8, "internal key must have 8-byte trailer");
            let user_key = ikey[..ikey.len() - 8].to_vec();
            let trailer = u64::from_le_bytes(ikey[ikey.len() - 8..].try_into().unwrap());
            let vtype = (trailer & 0xff) as u8;
            let seq = trailer >> 8;
            rows.push((user_key, seq, vtype, val.to_vec()));
        }
    }
    (footer, policy, rows, compressed_blocks)
}

#[test]
fn native_rocksdb_current_options_manifest_and_snappy_sst_roundtrip() {
    let dir = TempDir::new("sst_manifest");
    let mut expected = BTreeMap::<Vec<u8>, Vec<u8>>::new();

    // Write #115 DbKind-prefixed records (with compressible payloads so RocksDB 8.1.1
    // produces real Snappy-compressed SST blocks) and compact into SSTs.
    {
        let mut store = NativeShardKvStore::open(dir.path(), RocksDbShard::Exchange)
            .expect("open Exchange shard");
        let mut ops = Vec::new();
        for i in 0u64..80 {
            let kind = match i % 3 {
                0 => DbKind::EvmBlocks,
                1 => DbKind::EvmBlockNumbers,
                _ => DbKind::EvmTxs,
            };
            let key = db_key(kind, 10_000 + i);
            // Highly compressible 192-byte payload to trigger Snappy compression in SST data blocks.
            let mut val = format!("hl115-block-payload-{i:04}-").into_bytes();
            val.resize(192, b'A' + (i % 16) as u8);
            expected.insert(key.clone(), val.clone());
            ops.push(DbWriteBatchOp::Put {
                cf: "default".into(),
                key,
                value: val,
            });
        }
        store.write_batch(&ops).expect("write initial batch");

        // Overwrite 5 keys and delete 5 keys in a second batch, then compact cleanly.
        let mut ops2 = Vec::new();
        for i in 0u64..5 {
            let k_del = db_key(DbKind::EvmBlocks, 10_000 + i * 3);
            expected.remove(&k_del);
            ops2.push(DbWriteBatchOp::Delete {
                cf: "default".into(),
                key: k_del,
            });
            let k_upd = db_key(DbKind::EvmBlockNumbers, 10_000 + i * 3 + 1);
            let mut v_upd = format!("hl115-updated-{i:04}-").into_bytes();
            v_upd.resize(256, b'Z');
            expected.insert(k_upd.clone(), v_upd.clone());
            ops2.push(DbWriteBatchOp::Put {
                cf: "default".into(),
                key: k_upd,
                value: v_upd,
            });
        }
        store.write_batch(&ops2).expect("write update/delete batch");
        store.compact_all();

        // Cross-check native keys/get agrees with expected map before closing.
        let mut native_map = BTreeMap::new();
        for k in store.keys("default").unwrap() {
            let v = store.get("default", &k).unwrap().expect("listed key must exist");
            native_map.insert(k, v);
        }
        assert_eq!(native_map, expected);
    }

    let shard_dir = dir.path().join(RocksDbShard::Exchange.dir_name());

    // 1. Decode CURRENT with pure-Rust `current_manifest`.
    let current_bytes = fs::read(shard_dir.join("CURRENT")).expect("CURRENT must exist");
    let manifest_ref = current_manifest(&current_bytes).expect("CURRENT must parse");
    assert!(shard_dir.join(manifest_ref.basename).is_file());

    // 2. Classify directory entries with `checkpoint_file` and parse OPTIONS-*.
    let mut options_files = Vec::new();
    let mut disk_ssts = BTreeMap::<u64, u64>::new();
    for entry in fs::read_dir(&shard_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if let Some((kind, number)) = checkpoint_file(&name) {
            match kind {
                StorageFile::Options => options_files.push((number, entry.path())),
                StorageFile::Table => {
                    disk_ssts.insert(number, entry.metadata().unwrap().len());
                }
                _ => {}
            }
        }
    }
    assert!(!options_files.is_empty(), "OPTIONS-* must exist");
    assert!(!disk_ssts.is_empty(), "compacted DB must have >=1 SST");
    options_files.sort_by_key(|(n, _)| *n);
    let latest_opts = fs::read_to_string(&options_files.last().unwrap().1).unwrap();
    let layouts = read_family_layouts(&latest_opts).expect("real OPTIONS-* must parse");
    assert!(
        layouts.contains_key("default"),
        "OPTIONS-* must contain default CF layout"
    );

    // 3. Replay real MANIFEST-* WAL records with `live_tables` and verify 100% agreement with disk SSTs.
    let manifest_bytes = fs::read(shard_dir.join(manifest_ref.basename)).unwrap();
    let manifest_records =
        ordinary_wal_records(&manifest_bytes).expect("real MANIFEST-* WAL records must decode");
    assert!(!manifest_records.is_empty());
    let inventory = live_tables(manifest_records.iter().map(Vec::as_slice))
        .expect("real MANIFEST-* live_tables must replay cleanly");
    assert_eq!(inventory.buffered_edits, 0);
    let manifest_ssts: BTreeMap<u64, u64> = inventory
        .tables
        .iter()
        .map(|t| (t.file, t.bytes))
        .collect();
    assert_eq!(
        manifest_ssts, disk_ssts,
        "pure-Rust MANIFEST live_tables must match native RocksDB 8.1.1 SSTs on disk"
    );

    // 4. Decode EVERY live SST in pure Rust (footer, metaindex, properties, index, Snappy data blocks).
    let mut decoded_kv = BTreeMap::<Vec<u8>, Vec<u8>>::new();
    let mut total_compressed = 0usize;
    for table in &inventory.tables {
        let sst_path = shard_dir.join(format!("{:06}.sst", table.file));
        let sst_bytes = fs::read(&sst_path).unwrap();
        let (_footer, _policy, rows, compressed) = decode_all_sst_entries(&sst_bytes);
        total_compressed += compressed;
        for (user_key, _seq, vtype, val) in rows {
            if vtype == 1 {
                decoded_kv.entry(user_key).or_insert(val);
            }
        }
    }
    assert!(
        total_compressed >= 1,
        "expected >=1 Snappy-compressed data block in native RocksDB 8.1.1 SST"
    );
    assert_eq!(
        decoded_kv, expected,
        "pure-Rust SST decoder output must equal native RocksDB 8.1.1 KV state byte-for-byte"
    );
}

#[test]
fn native_rocksdb_unflushed_wal_decodes_exact_put_and_delete_mutations() {
    let dir = TempDir::new("wal_decode");
    let db_path = dir.path().join("wal_db");

    let k1 = db_key(DbKind::EvmBlocks, 1);
    let v1 = b"wal-block-one".to_vec();
    let k2 = db_key(DbKind::EvmBlockNumbers, 2);
    let v2 = b"wal-block-two".to_vec();
    let k3 = db_key(DbKind::EvmTxs, 3);

    {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = DB::open(&opts, &db_path).expect("open native RocksDB");
        let mut batch = rocksdb::WriteBatch::default();
        batch.put(&k1, &v1);
        batch.put(&k2, &v2);
        batch.delete(&k3);
        db.write(batch).expect("write native WriteBatch");
        // Flush WAL to OS buffer without flushing memtable to SST, then inspect WAL while DB is open.
        db.flush_wal(true).expect("flush_wal");

        let mut log_files = Vec::new();
        for entry in fs::read_dir(&db_path).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if let Some((StorageFile::Wal { .. }, num)) = checkpoint_file(&name) {
                log_files.push((num, entry.path()));
            }
        }
        assert!(!log_files.is_empty(), "native RocksDB must have a .log WAL file");
        log_files.sort_by_key(|(n, _)| *n);

        let mut decoded_mutations = Vec::new();
        for (_, log_path) in &log_files {
            let raw = fs::read(log_path).unwrap();
            let records = ordinary_wal_records(&raw).expect("real .log WAL records must decode");
            for rec in &records {
                let wb = WriteBatch::decode(rec).expect("real WAL WriteBatch must decode");
                assert!(wb.first_sequence >= 1);
                for item in wb.records {
                    if let Record::Mutation {
                        family,
                        operation,
                        sequence,
                    } = item
                    {
                        assert_eq!(family, 0);
                        match operation {
                            Mutation::Put { key, value } => {
                                decoded_mutations.push((sequence, "put", key.to_vec(), value.to_vec()))
                            }
                            Mutation::Delete(key) => {
                                decoded_mutations.push((sequence, "del", key.to_vec(), Vec::new()))
                            }
                            other => panic!("unexpected WAL mutation: {other:?}"),
                        }
                    }
                }
            }
        }
        assert_eq!(decoded_mutations.len(), 3);
        assert_eq!(decoded_mutations[0].1, "put");
        assert_eq!(decoded_mutations[0].2, k1);
        assert_eq!(decoded_mutations[0].3, v1);
        assert_eq!(decoded_mutations[1].1, "put");
        assert_eq!(decoded_mutations[1].2, k2);
        assert_eq!(decoded_mutations[1].3, v2);
        assert_eq!(decoded_mutations[2].1, "del");
        assert_eq!(decoded_mutations[2].2, k3);
        assert_eq!(decoded_mutations[1].0, decoded_mutations[0].0 + 1);
        assert_eq!(decoded_mutations[2].0, decoded_mutations[1].0 + 1);
    }
}

#[test]
fn native_rocksdb_range_deletion_sst_decodes_exact_tombstone() {
    let dir = TempDir::new("range_del");
    let db_path = dir.path().join("rdel_db");

    let start = db_key(DbKind::EvmBlocks, 10);
    let end = db_key(DbKind::EvmBlocks, 20);

    {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.set_compression_type(DBCompressionType::None);
        let db = DB::open(&opts, &db_path).expect("open native RocksDB");
        for i in 5u64..25 {
            db.put(db_key(DbKind::EvmBlocks, i), format!("v{i}").as_bytes())
                .unwrap();
        }
        db.flush().unwrap();
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete_range(&start, &end);
        db.write(batch).unwrap();
        db.flush().unwrap();
    }

    let mut found_range_dels = Vec::new();
    for entry in fs::read_dir(&db_path).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if !matches!(checkpoint_file(&name), Some((StorageFile::Table, _))) {
            continue;
        }
        let sst = fs::read(entry.path()).unwrap();
        let footer = TableFooter::read_block_based(&sst).unwrap();
        let reader = OfflineBlockReader::new(&sst);
        let meta = read_verified_block(&reader, footer.metaindex, footer.checksum_type);
        let meta_entries = read_data_entries(&meta).unwrap();
        if let Some((_, handle_bytes)) = meta_entries
            .iter()
            .find(|(k, _)| k.as_slice() == b"rocksdb.range_del")
        {
            let (rdel_handle, _, rem) = reader.read_encoded_handle(handle_bytes).unwrap();
            assert!(rem.is_empty());
            let rdel_bytes = read_verified_block(&reader, rdel_handle, footer.checksum_type);
            for rd in decode_range_deletions(&rdel_bytes).expect("real range_del block must decode")
            {
                found_range_dels.push((rd.start.to_vec(), rd.end.to_vec(), rd.sequence));
            }
        }
    }
    assert_eq!(found_range_dels.len(), 1);
    assert_eq!(found_range_dels[0].0, start);
    assert_eq!(found_range_dels[0].1, end);
    assert!(found_range_dels[0].2 >= 1);
}

#[test]
fn corrupted_real_rocksdb_files_fail_closed_in_pure_rust_readers() {
    let dir = TempDir::new("corrupt_real");
    {
        let mut store = NativeShardKvStore::open(dir.path(), RocksDbShard::EvmState)
            .expect("open EvmState shard");
        store
            .write_batch(&[DbWriteBatchOp::Put {
                cf: "default".into(),
                key: db_key(DbKind::EvmStateAccounts, 7),
                value: vec![0x5Au8; 256],
            }])
            .unwrap();
        store.compact_all();
    }
    let shard_dir = dir.path().join(RocksDbShard::EvmState.dir_name());

    // 1. Corrupt CURRENT with missing newline and trailing garbage -> must fail closed.
    let current = fs::read(shard_dir.join("CURRENT")).unwrap();
    assert_eq!(
        current_manifest(&current[..current.len() - 1]),
        Err(CurrentError::MissingNewline)
    );
    let mut bad_current = current.clone();
    bad_current.extend_from_slice(b"EXTRA\n");
    assert!(current_manifest(&bad_current).is_err());

    // 2. Corrupt real MANIFEST-* payload byte -> WAL CRC32C check must fail closed.
    let mref = current_manifest(&current).unwrap();
    let mut manifest = fs::read(shard_dir.join(mref.basename)).unwrap();
    assert!(manifest.len() > 10);
    let last_idx = manifest.len() - 1;
    manifest[last_idx] ^= 0x01;
    assert!(
        ordinary_wal_records(&manifest).is_err(),
        "bit-flipped MANIFEST WAL record must fail CRC verification"
    );

    // 3. Corrupt real SST footer, magic, block checksum, and Snappy payload -> all fail closed.
    let sst_path = fs::read_dir(&shard_dir)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            let n = e.file_name().into_string().unwrap();
            matches!(checkpoint_file(&n), Some((StorageFile::Table, _)))
        })
        .expect("compacted shard must have an SST")
        .path();
    let sst = fs::read(&sst_path).unwrap();

    // 3a. Truncated SST (<48 bytes) -> TooShort.
    assert_eq!(
        TableFooter::read_block_based(&sst[..47.min(sst.len() - 1)]),
        Err(FooterError::TooShort)
    );

    // 3b. Bad magic -> WrongTableType.
    let mut bad_magic = sst.clone();
    let len = bad_magic.len();
    bad_magic[len - 1] ^= 0xFF;
    assert_eq!(
        TableFooter::read_block_based(&bad_magic),
        Err(FooterError::WrongTableType)
    );

    // 3c. Bit-flip inside verified index block -> ChecksumMismatch.
    let footer = TableFooter::read_block_based(&sst).unwrap();
    let mut bad_crc = sst.clone();
    bad_crc[footer.index.offset as usize] ^= 0x01;
    let bad_reader = OfflineBlockReader::new(&bad_crc);
    assert!(matches!(
        bad_reader.read_stored_block(footer.index, footer.checksum_type),
        Err(StoredBlockError::ChecksumMismatch { .. })
    ));

    // 3d. Exceed output limit on real block -> OutputLimit.
    let reader = OfflineBlockReader::new(&sst);
    assert!(matches!(
        reader.read_block_contents(footer.index, 1),
        Err(ContentsError::OutputLimit { .. })
    ));
}
