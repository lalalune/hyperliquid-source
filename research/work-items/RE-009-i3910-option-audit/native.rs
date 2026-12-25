#![forbid(unsafe_code)]
use node115_db::{
    db_home::{DbHome, publish::Staging},
    rocks_db::RocksDbShard::EvmState,
};
use node115_rocksdb_checkpoint::{checkpoint_evm_staged, open_all};
use rocksdb::{DB, Options, checkpoint::Checkpoint};
use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::args_os().nth(1).unwrap());
    let live = root.join("live");
    fs::create_dir(&live).unwrap();
    let dbs = open_all(&DbHome::new(&live).unwrap());
    assert_eq!(dbs.len(), 3);
    for (&shard, db) in &dbs {
        let path = db.path();
        assert_eq!(path, live.join(shard.dir_name()));
        let families = DB::list_cf(&Options::default(), path).unwrap();
        assert_eq!(families, ["default"]);
        let options = fs::read_dir(path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("OPTIONS-")
            })
            .max()
            .unwrap();
        let bytes = fs::read_to_string(options).unwrap();
        let lines = bytes.lines().map(str::trim).collect::<Vec<_>>();
        for field in [
            "compression=kSnappyCompression",
            "bottommost_compression=kDisableCompressionOption",
            "wal_compression=kNoCompression",
            "persist_stats_to_disk=false",
        ] {
            assert!(lines.contains(&field), "missing {field}");
        }
        assert!(
            !lines
                .iter()
                .any(|s| s.starts_with("compression_per_level="))
        );
        eprintln!(
            "persisted {shard} only=default mode=snappy bottom=inherit per-level=omitted wal=off stats=false"
        );
        let locked = DB::open(&Options::default(), path).err().unwrap();
        assert!(locked.to_string().to_lowercase().contains("lock"));
        let before = vec![shard.dir_name().as_bytes()[0]; 65536];
        db.put(b"item", &before).unwrap();
        db.flush().unwrap();
        if shard == EvmState {
            let blocked = root.join("blocked");
            fs::create_dir(&blocked).unwrap();
            let obstacle = blocked.join("EvmState");
            fs::write(&obstacle, b"retain").unwrap();
            let mut staging = Staging::new(root.to_string_lossy());
            let failure = checkpoint_evm_staged(&dbs, &blocked, &mut staging, &mut |_| {
                panic!("unexpected marker command")
            })
            .unwrap_err();
            assert!(failure.to_string().to_lowercase().contains("exist"));
            assert_eq!(fs::read(&obstacle).unwrap(), b"retain");
            assert_eq!(db.get(b"item").unwrap().unwrap(), before);
            eprintln!("adapter EvmState existing-file=err file=retained database=live");
        }
        let copy = root.join(shard.dir_name());
        {
            let checkpoint = Checkpoint::new(db).unwrap();
            let invalid = checkpoint.create_checkpoint("bad\0path").unwrap_err();
            assert!(invalid.to_string().contains("CString"));
            let existing = checkpoint.create_checkpoint(&root).unwrap_err();
            assert!(existing.to_string().to_lowercase().contains("exist"));
            checkpoint.create_checkpoint(&copy).unwrap();
        }
        db.put(b"item", b"after").unwrap();
        assert_eq!(db.get(b"item").unwrap().unwrap(), b"after");
        let saved = DB::open_for_read_only(&Options::default(), copy, false).unwrap();
        assert_eq!(saved.get(b"item").unwrap().unwrap(), before);
        eprintln!("verified {shard} locked=err nul=err existing=err live=after copy=before");
    }
}
