//! RE-009 #3910, node #115, explicit selector 2 at 0x38c310c.
use node115_rocksdb_checkpoint::{Databases, OwnedHome, checkpoint_evm_at};
use std::{
    fs, io,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

fn fixture(label: &str, run: impl FnOnce(&Path)) {
    let root = std::env::temp_dir().join(format!("evm-{label}-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| run(&root)));
    fs::remove_dir_all(root).unwrap();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn failure(dbs: &Databases, directory: &Path) -> String {
    let payload = catch_unwind(AssertUnwindSafe(|| checkpoint_evm_at(dbs, directory)))
        .expect_err("expected the checkpoint to unwind");
    if let Some(message) = payload.downcast_ref::<&str>() {
        return message.to_string();
    }
    *payload.downcast::<String>().unwrap()
}

// 43-byte slices at 0x47b363 and 0x46e992.
const RESULT: &str = "called `Result::unwrap()` on an `Err` value";
const OPTION: &str = "called `Option::unwrap()` on a `None` value";

#[test]
fn directory_error_precedes_missing_shard() {
    fixture("blocked", |root| {
        let dest = root.join("dest");
        fs::write(&dest, b"keep").unwrap();
        assert!(failure(&Databases::new(), &dest).starts_with(RESULT));
        assert_eq!(fs::read(dest).unwrap(), b"keep");
    });
}

#[test]
fn missing_shard_leaves_prepared_directory_empty() {
    fixture("absent", |root| {
        let dest = root.join("nested/dest");
        assert_eq!(failure(&Databases::new(), &dest), OPTION);
        assert_eq!(fs::read_dir(dest).unwrap().count(), 0);
    });
}

#[test]
fn nonempty_core_hub_still_misses_selector_two() {
    fixture("core", |root| {
        let live = root.join("live");
        fs::create_dir(&live).unwrap();
        let hub = OwnedHome::<false>::new(live.to_str().unwrap().to_owned()).into_hub(None);
        let dest = root.join("dest");
        assert_eq!(failure(&hub.dbs, &dest), OPTION);
        assert_eq!(fs::read_dir(dest).unwrap().count(), 0);
    });
}

#[test]
fn copy_error_stops_before_marker_and_allows_retry() {
    fixture("collision", |root| {
        let live = root.join("live");
        fs::create_dir(&live).unwrap();
        let hub = OwnedHome::<true>::new(live.to_str().unwrap().to_owned()).into_hub(None);
        let dest = root.join("dest");
        let shard = dest.join("EvmState");
        let marker = dest.join("CHECKPOINT_COMPLETE_EVMSTATE");
        fs::create_dir(&dest).unwrap();
        fs::write(&shard, b"keep").unwrap();
        assert!(failure(&hub.dbs, &dest).starts_with(RESULT));
        assert_eq!(fs::read(&shard).unwrap(), b"keep");
        assert!(!marker.exists());
        assert!(!root.join("tmp").exists());

        // An explicit save still attempts the copy with an old marker.
        fs::write(&marker, b"old").unwrap();
        assert!(failure(&hub.dbs, &dest).starts_with(RESULT));
        assert_eq!(fs::read(&marker).unwrap(), b"old");
        fs::remove_file(&marker).unwrap();

        fs::remove_file(&shard).unwrap();
        let snapshot = checkpoint_evm_at(&hub.dbs, &dest).unwrap();
        snapshot.marker.unwrap().unwrap();
        assert!(shard.join("CURRENT").is_file());
        assert_eq!(fs::read(marker).unwrap(), b"");
        assert_eq!(
            checkpoint_evm_at(&hub.dbs, &live).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    });
}
