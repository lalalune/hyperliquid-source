#![forbid(unsafe_code)]

use rocksdb::{DB, Options, checkpoint::Checkpoint};
use std::path::{Path, PathBuf};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;


fn more(db: &DB, args: &[String]) -> Result<(), rocksdb::Error> {
    let mut batch = rocksdb::WriteBatch::default();
    batch.put(b"k1", b"v1");
    batch.delete(b"k0");
    batch.put(args[0].as_bytes(), args[1].as_bytes());
    db.write(batch)?;
    db.put(b"k2", b"v2")?;
    let _ = db.get(b"k1")?;
    if let Some(v) = db.get_pinned(b"k2")? {
        println!("{}", v.len());
    }
    db.delete(b"k2")?;
    for item in db.iterator(rocksdb::IteratorMode::Start) {
        let (k, v) = item?;
        println!("{} {}", k.len(), v.len());
    }
    for item in db.prefix_iterator(b"k") {
        let (k, _) = item?;
        println!("{}", k.len());
    }
    let mut it = db.raw_iterator();
    it.seek_to_last();
    while it.valid() {
        println!("{:?}", it.key().map(|k| k.len()));
        it.prev();
    }
    db.flush()?;
    db.compact_range::<&[u8], &[u8]>(None, None);
    println!("{:?}", db.property_int_value("rocksdb.estimate-num-keys")?);
    let res = db.multi_get([b"k1".to_vec(), b"k3".to_vec()]);
    println!("{}", res.len());
    let snap = db.snapshot();
    println!("{:?}", snap.get(b"k1")?.map(|v| v.len()));
    Ok(())
}

fn cfs(path: &Path) -> Result<(), rocksdb::Error> {
    let mut opts = Options::default();
    opts.create_if_missing(true);
    opts.create_missing_column_families(true);
    opts.set_max_open_files(512);
    opts.increase_parallelism(4);
    opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
    let mut bb = rocksdb::BlockBasedOptions::default();
    let cache = rocksdb::Cache::new_lru_cache(1 << 20);
    bb.set_block_cache(&cache);
    bb.set_bloom_filter(10.0, false);
    opts.set_block_based_table_factory(&bb);
    let descs = vec![rocksdb::ColumnFamilyDescriptor::new("x", Options::default())];
    let mut db = DB::open_cf_descriptors(&opts, path, descs)?;
    db.create_cf("y", &Options::default())?;
    {
        let cf = db.cf_handle("x").unwrap();
        db.put_cf(cf, b"a", b"b")?;
        let _ = db.get_cf(cf, b"a")?;
        db.delete_cf(cf, b"a")?;
        let mut wb = rocksdb::WriteBatch::default();
        wb.put_cf(cf, b"c", b"d");
        wb.delete_range_cf(cf, b"a", b"z");
        db.write(wb)?;
        for item in db.iterator_cf(cf, rocksdb::IteratorMode::End) {
            let _ = item?;
        }
        db.flush_cf(cf)?;
    }
    db.drop_cf("y")?;
    println!("{:?}", DB::list_cf(&opts, path)?);
    Ok(())
}

fn wider(path: &Path, sec: &Path) -> Result<(), rocksdb::Error> {
    let mut opts = Options::default();
    opts.create_if_missing(true);
    opts.set_write_buffer_size(64 << 20);
    opts.set_max_write_buffer_number(4);
    opts.set_target_file_size_base(64 << 20);
    opts.set_max_background_jobs(4);
    opts.set_keep_log_file_num(3);
    opts.set_bytes_per_sync(1 << 20);
    opts.set_level_compaction_dynamic_level_bytes(true);
    opts.optimize_level_style_compaction(512 << 20);
    opts.set_prefix_extractor(rocksdb::SliceTransform::create_fixed_prefix(8));
    opts.set_merge_operator_associative("m", |_k, ex, ops| {
        let mut out = ex.map(|v| v.to_vec()).unwrap_or_default();
        for op in ops { out.extend_from_slice(op); }
        Some(out)
    });
    let db = DB::open(&opts, path)?;
    let mut wo = rocksdb::WriteOptions::default();
    wo.set_sync(true);
    wo.disable_wal(false);
    db.put_opt(b"a", b"b", &wo)?;
    db.merge(b"a", b"c")?;
    let mut ro = rocksdb::ReadOptions::default();
    ro.set_iterate_upper_bound(b"z".to_vec());
    ro.set_prefix_same_as_start(true);
    ro.fill_cache(false);
    let _ = db.get_opt(b"a", &ro)?;
    let _ = db.get_pinned_opt(b"a", &rocksdb::ReadOptions::default())?;
    for item in db.iterator_opt(rocksdb::IteratorMode::From(b"a", rocksdb::Direction::Forward), ro) {
        let _ = item?;
    }
    db.delete_range_cf(db.cf_handle("default").unwrap(), b"a", b"b")?;
    let lf = db.live_files()?;
    println!("{}", lf.len());
    println!("{}", db.latest_sequence_number());
    db.set_options(&[("disable_auto_compactions", "true")])?;
    db.flush_wal(true)?;
    let mut fo = rocksdb::FlushOptions::default();
    fo.set_wait(true);
    db.flush_opt(&fo)?;
    let ro_db = DB::open_for_read_only(&Options::default(), path, false)?;
    let _ = ro_db.get(b"a")?;
    let sdb = DB::open_as_secondary(&Options::default(), path, sec)?;
    sdb.try_catch_up_with_primary()?;
    let sst_opts = Options::default();
    let mut w = rocksdb::SstFileWriter::create(&sst_opts);
    w.open(sec.join("x.sst"))?;
    w.put(b"q", b"r")?;
    w.finish()?;
    db.ingest_external_file(vec![sec.join("x.sst")])?;
    let mut be = rocksdb::backup::BackupEngine::open(&rocksdb::backup::BackupEngineOptions::new(sec.join("b"))?, &rocksdb::Env::new()?)?;
    be.create_new_backup_flush(&db, true)?;
    println!("{}", be.get_backup_info().len());
    Ok(())
}

fn main() {
    let _ = &ALLOC;
    let args: Vec<String> = std::env::args().collect();
    let mut opts = Options::default();
    opts.create_if_missing(true);
    opts.create_missing_column_families(true);
    let db = DB::open(&opts, &args[1]).unwrap();
    let dest = PathBuf::from(&args[2]);
    Checkpoint::new(&db).unwrap().create_checkpoint(&dest).unwrap();
    println!("{:?}", db.property_value("rocksdb.size-all-mem-tables"));
    let other = DB::open_cf(&opts, Path::new(&args[3]), ["a", "b"]).unwrap();
    drop(other);
    more(&db, &args).unwrap();
    cfs(Path::new(&args[4])).unwrap();
    wider(Path::new(&args[5]), Path::new(&args[6])).unwrap();
    DB::destroy(&opts, Path::new(&args[3])).unwrap();
}
