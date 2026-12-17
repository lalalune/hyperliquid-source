//! #115 formats "{home}/checkpoint" before both the exact and latest scans.
use node115_db::db_home::DbHome;
use std::fs;

#[test]
fn exact_and_latest_scan_the_same_outer_directory() {
    struct Tree(std::path::PathBuf);
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = std::env::temp_dir().join(format!("db-home-nested-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let _tree = Tree(root.clone());
    let home = DbHome::new(&root).unwrap();
    let decoy = root.join("5000");
    fs::create_dir(&decoy).unwrap();
    fs::write(decoy.join("CHECKPOINT_COMPLETE"), b"").unwrap();
    assert!(home.find_checkpoint_at(5000).is_none());
    assert!(home.discover_checkpoints().unwrap().is_empty());

    let path = root.join("checkpoint/5000");
    fs::create_dir_all(&path).unwrap();
    fs::create_dir(path.join("CHECKPOINT_COMPLETE")).unwrap();
    assert!(home.find_checkpoint_at(5000).is_none());
    fs::write(path.join("CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
    let exact = home.find_checkpoint_at(5000).unwrap();
    assert_eq!(exact.path, path);
    assert_eq!(home.load_latest_checkpoint(None).unwrap(), exact);
    assert_eq!(home.scan_checkpoints().unwrap(), [exact]);
    assert_eq!(
        home.discover_checkpoints().unwrap(),
        home.scan_checkpoints().unwrap()
    );
    assert!(home.find_checkpoint_at(5001).is_none());
}

#[test]
fn spellings_reach_the_shard_marker_unchanged() {
    use node115_db::{db_home::CheckpointHome, rocks_db::RocksDbShard::EvmState};
    use std::path::Path;

    for root in ["db", "db/", "/db//", "/", "./a/./b", "δ"] {
        let db = DbHome::new(Path::new(root)).unwrap();
        let spelling = CheckpointHome(root.to_owned());
        let base = format!("{root}/checkpoint");
        assert_eq!(db.checkpoint_subdir().as_os_str(), base.as_str());
        assert_eq!(spelling.base(), base);
        for height in [0, 1, u64::MAX] {
            let dir = db.checkpoint_dir_for_height(height);
            let expected = format!("{base}/{height}");
            assert_eq!(dir.as_os_str(), expected.as_str());
            assert_eq!(spelling.path(height).as_os_str(), expected.as_str());
            assert_eq!(
                EvmState.checkpoint_complete_marker_path(&dir).as_os_str(),
                format!("{expected}/CHECKPOINT_COMPLETE_EVMSTATE").as_str()
            );
        }
    }
    let empty = DbHome::new(Path::new("")).unwrap();
    assert_eq!(
        empty.checkpoint_dir_for_height(0).as_os_str(),
        "checkpoint/0"
    );
    assert_eq!(
        CheckpointHome(String::new()).path(0).as_os_str(),
        "/checkpoint/0"
    );
}

#[cfg(unix)]
#[test]
fn offline_non_utf8_home_keeps_its_bytes() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};
    let db = DbHome::new(Path::new(OsStr::from_bytes(b"a\xff"))).unwrap();
    assert_eq!(
        db.checkpoint_dir_for_height(42).as_os_str().as_bytes(),
        b"a\xff/checkpoint/42"
    );
}
