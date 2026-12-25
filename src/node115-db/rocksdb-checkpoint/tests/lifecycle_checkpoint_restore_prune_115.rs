#![forbid(unsafe_code)]
//! Full lifecycle native C++ RocksDB 8.1.1 integration & SIGKILL crash-durability
//! tests for node #115 storage (#3910):
//!   open -> write -> checkpoint -> snapshot isolation -> discover -> restore
//!   -> prune -> SIGKILL mid-checkpoint / mid-restore -> clean retry -> corruption.
//!
//! Uses only caller-owned synthetic trees under `std::env::temp_dir()`.

use node115_db::{
    db_home::{
        COPY_HEIGHT_FILE, CheckpointMode, DbHome, ScanError,
        publish::{self, Staging},
    },
    db_hub::DbKind,
    rocks_db::RocksDbShard,
};
use node115_rocksdb_checkpoint::{
    NativeShardKvStore, OwnedHome, PROPERTY_NAMES, checkpoint_evm, checkpoint_evm_staged, open_all,
};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Duration,
};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "hl115-lifecycle-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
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

fn run_command_checked(mut cmd: Command) -> io::Result<()> {
    let status = cmd.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("command failed: {status}")))
    }
}

fn evm_key(kind: DbKind, id: u64) -> Vec<u8> {
    kind.prefixed_key(&id.to_be_bytes())
}

/// Child helper invoked via self-re-exec for real SIGKILL mid-checkpoint and
/// mid-restore durability tests.
#[test]
fn lifecycle_sigkill_child_helper_noop_unless_selected() {
    let Ok(mode) = env::var("HL115_LIFECYCLE_CHILD_MODE") else {
        return;
    };
    let live_dir = PathBuf::from(env::var("HL115_LIFECYCLE_LIVE_DIR").expect("live dir"));
    let aux_dir = PathBuf::from(env::var("HL115_LIFECYCLE_AUX_DIR").expect("aux dir"));

    match mode.as_str() {
        "sigkill_mid_checkpoint_publish" => {
            let live_home = DbHome::new(&live_dir).expect("live home");
            let archive_home = DbHome::new(&aux_dir).expect("archive home");
            let dbs = open_all(&live_home);
            let evm = &dbs[&RocksDbShard::EvmState];
            evm.put(evm_key(DbKind::EvmBlocks, 500), b"block_500_committed")
                .expect("put block 500");
            evm.put(evm_key(DbKind::EvmStateAccounts, 1), b"acct_500_committed")
                .expect("put acct 500");
            evm.flush().expect("flush live evm");

            let target_dir = archive_home.checkpoint_dir_for_height(500);
            let mut staging = Staging::new(archive_home.root().to_string_lossy());
            // Let RocksDB create the checkpoint files, then pause BEFORE moving
            // CHECKPOINT_COMPLETE_EvmState into place so parent sends SIGKILL!
            let _ = checkpoint_evm_staged(&dbs, &target_dir, &mut staging, &mut |_mv_cmd| {
                println!("HL115_LIFECYCLE_READY");
                let _ = io::stdout().flush();
                thread::sleep(Duration::from_secs(60));
                Ok(())
            });
        }
        "sigkill_mid_restore_copy" => {
            let archive_home = DbHome::new(&live_dir).expect("archive home");
            let restore_home = DbHome::new(&aux_dir).expect("restore home");
            let cand = archive_home
                .find_checkpoint_at(100)
                .expect("find checkpoint 100");
            let _ = OwnedHome::<true>::from_checkpoint(
                &restore_home,
                &cand,
                CheckpointMode::Checkpoint,
                |p| fs::remove_dir_all(p),
                |_cp_cmd| {
                    // Simulate partial/interrupted directory copy before SIGKILL.
                    let partial = restore_home.evm_state_dir();
                    fs::create_dir_all(&partial).expect("create partial evm dir");
                    fs::write(partial.join("CURRENT"), b"PARTIAL_TRUNCATED")
                        .expect("write partial CURRENT");
                    println!("HL115_LIFECYCLE_READY");
                    let _ = io::stdout().flush();
                    thread::sleep(Duration::from_secs(60));
                    Ok(())
                },
            );
        }
        other => panic!("unexpected child mode: {other}"),
    }
}

fn spawn_and_sigkill_when_ready(mode: &str, live_dir: &Path, aux_dir: &Path) {
    let exe = env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "lifecycle_sigkill_child_helper_noop_unless_selected",
            "--nocapture",
        ])
        .env("HL115_LIFECYCLE_CHILD_MODE", mode)
        .env("HL115_LIFECYCLE_LIVE_DIR", live_dir)
        .env("HL115_LIFECYCLE_AUX_DIR", aux_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).expect("read child line") > 0 {
        if line.contains("HL115_LIFECYCLE_READY") {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "child never reached ready state for mode {mode}");

    child.kill().expect("send SIGKILL to child");
    let status = child.wait().expect("wait on killed child");
    assert!(
        !status.success(),
        "SIGKILL'd child must exit with non-zero signal status, got {status}"
    );
}

#[test]
fn full_lifecycle_open_write_checkpoint_restore_and_prune_on_native_rocksdb_811() {
    let root = TempDir::new("full");
    let live_home = DbHome::new(&root.path().join("live")).expect("live home");
    let archive_home = DbHome::new(&root.path().join("archive")).expect("archive home");
    let restore_home = DbHome::new(&root.path().join("restored")).expect("restore home");
    fs::create_dir_all(live_home.root()).expect("mkdir live");
    fs::create_dir_all(archive_home.root()).expect("mkdir archive");

    // 1. Open all 3 shards on native C++ RocksDB 8.1.1 and write height-100 state.
    let dbs = open_all(&live_home);
    let evm = &dbs[&RocksDbShard::EvmState];
    let k_blk_100 = evm_key(DbKind::EvmBlocks, 100);
    let k_acct_a = evm_key(DbKind::EvmStateAccounts, 1);
    let k_acct_b = evm_key(DbKind::EvmStateAccounts, 2);
    evm.put(&k_blk_100, b"block_100_v1").expect("put blk 100");
    evm.put(&k_acct_a, b"acct_a_at_100").expect("put acct a");
    evm.put(&k_acct_b, b"acct_b_at_100").expect("put acct b");
    evm.flush().expect("flush height 100");

    // 2. Checkpoint height 100 and verify all 3 #115 RocksDB property queries succeed.
    let mut observed_100 = false;
    let snap_100 = checkpoint_evm(&dbs, &archive_home, 100, |props| {
        observed_100 = true;
        assert_eq!(props.len(), 3);
        for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc, RocksDbShard::EvmState] {
            for name in PROPERTY_NAMES {
                assert!(
                    props[&shard][name].is_some(),
                    "missing RocksDB property {name} for {shard:?}"
                );
            }
        }
    })
    .expect("checkpoint 100");
    assert!(observed_100);
    assert!(snap_100.marker.expect("marker written").is_ok());
    assert!(
        RocksDbShard::EvmState
            .checkpoint_complete_marker_path(&snap_100.directory)
            .is_file()
    );

    // 3. Re-checkpointing height 100 is idempotent and skips property queries.
    let mut observed_again = false;
    let snap_100_repeat = checkpoint_evm(&dbs, &archive_home, 100, |_| {
        observed_again = true;
    })
    .expect("repeat checkpoint 100");
    assert!(!observed_again);
    assert!(snap_100_repeat.marker.is_none());

    // 4. Mutate/delete/compact live DB at heights 200 and 300 and checkpoint both.
    let k_blk_200 = evm_key(DbKind::EvmBlocks, 200);
    let k_blk_300 = evm_key(DbKind::EvmBlocks, 300);
    evm.put(&k_blk_200, b"block_200_v2").expect("put blk 200");
    evm.put(&k_acct_a, b"acct_a_at_200").expect("overwrite acct a");
    evm.delete(&k_acct_b).expect("delete acct b");
    evm.flush().expect("flush 200");
    evm.compact_range::<&[u8], &[u8]>(None, None);
    let snap_200 = checkpoint_evm(&dbs, &archive_home, 200, |_| {}).expect("checkpoint 200");
    assert!(snap_200.marker.expect("marker 200").is_ok());

    evm.put(&k_blk_300, b"block_300_v3").expect("put blk 300");
    evm.put(&k_acct_a, b"acct_a_at_300").expect("overwrite acct a 300");
    evm.flush().expect("flush 300");
    let snap_300 = checkpoint_evm(&dbs, &archive_home, 300, |_| {}).expect("checkpoint 300");
    assert!(snap_300.marker.expect("marker 300").is_ok());

    // 5. Discover all 3 checkpoints and restore height 100 into a fresh DbHome.
    let mut discovered: Vec<u64> = archive_home
        .discover_checkpoints()
        .expect("discover checkpoints")
        .into_iter()
        .map(|c| c.height)
        .collect();
    discovered.sort();
    assert_eq!(discovered, vec![100, 200, 300]);

    let cand_100 = archive_home
        .find_checkpoint_at(100)
        .expect("find checkpoint 100");
    let (restored_owner, writes) = OwnedHome::<true>::from_checkpoint(
        &restore_home,
        &cand_100,
        CheckpointMode::Checkpoint,
        |p| fs::remove_dir_all(p),
        run_command_checked,
    )
    .expect("restore height 100");
    assert!(writes.height.is_ok());
    assert!(writes.marker.expect("restore marker").is_ok());
    assert_eq!(
        fs::read_to_string(restore_home.root().join(COPY_HEIGHT_FILE))
            .expect("read cp_checkpoint_height")
            .trim(),
        "100"
    );
    assert!(restore_home.checkpoint_dir_for_height(100).join("EvmState").is_dir());

    // Verify restored DB opens cleanly in real native RocksDB 8.1.1 with exact
    // height-100 snapshot isolation (unaffected by 200/300 mutations & compaction).
    {
        let restored_db = restored_owner.open(RocksDbShard::EvmState, None);
        assert_eq!(
            restored_db.get(&k_blk_100).expect("get blk 100").as_deref(),
            Some(b"block_100_v1".as_slice())
        );
        assert_eq!(
            restored_db.get(&k_acct_a).expect("get acct a").as_deref(),
            Some(b"acct_a_at_100".as_slice())
        );
        assert_eq!(
            restored_db.get(&k_acct_b).expect("get acct b").as_deref(),
            Some(b"acct_b_at_100".as_slice())
        );
        assert_eq!(restored_db.get(&k_blk_200).expect("get blk 200"), None);
        assert_eq!(restored_db.get(&k_blk_300).expect("get blk 300"), None);
    }
    drop(restored_owner);

    // 6. Prune archive checkpoints keeping the latest 2 ([200, 300]); height 100 removed.
    let mut pruned = Vec::new();
    archive_home
        .prune_checkpoints_with(
            2,
            |p| {
                pruned.push(p.to_path_buf());
                fs::remove_dir_all(p)
            },
            |_| {},
        )
        .expect("prune checkpoints");
    assert_eq!(pruned, vec![archive_home.checkpoint_dir_for_height(100)]);
    assert!(!archive_home.checkpoint_dir_for_height(100).exists());

    let mut remaining: Vec<u64> = archive_home
        .discover_checkpoints()
        .expect("discover remaining")
        .into_iter()
        .map(|c| c.height)
        .collect();
    remaining.sort();
    assert_eq!(remaining, vec![200, 300]);

    // Verify retained checkpoints 200 and 300 both open cleanly in native RocksDB 8.1.1!
    for (height, expected_acct_a, has_300) in [(200, b"acct_a_at_200", false), (300, b"acct_a_at_300", true)] {
        let verify_home = DbHome::new(&root.path().join(format!("verify-{height}"))).unwrap();
        let cand = archive_home.find_checkpoint_at(height).expect("find retained");
        let (owner, _) = OwnedHome::<true>::from_checkpoint(
            &verify_home,
            &cand,
            CheckpointMode::Zero,
            |p| fs::remove_dir_all(p),
            run_command_checked,
        )
        .expect("restore retained");
        let db = owner.open(RocksDbShard::EvmState, None);
        assert_eq!(
            db.get(&k_acct_a).unwrap().as_deref(),
            Some(expected_acct_a.as_slice())
        );
        assert_eq!(db.get(&k_acct_b).unwrap(), None);
        assert_eq!(db.get(&k_blk_300).unwrap().is_some(), has_300);
    }
    drop(dbs);
}

#[test]
fn sigkill_during_checkpoint_publication_leaves_live_db_intact_and_retry_recovers() {
    let root = TempDir::new("sigkill-ckpt");
    let live_dir = root.path().join("live");
    let archive_dir = root.path().join("archive");
    fs::create_dir_all(&live_dir).expect("mkdir live");
    fs::create_dir_all(&archive_dir).expect("mkdir archive");

    spawn_and_sigkill_when_ready("sigkill_mid_checkpoint_publish", &live_dir, &archive_dir);

    let live_home = DbHome::new(&live_dir).expect("live home");
    let archive_home = DbHome::new(&archive_dir).expect("archive home");

    // 1. Partial checkpoint directory exists on disk WITHOUT completion marker,
    //    so #115 discovery MUST reject it with ScanError::NoComplete!
    let partial_dir = archive_home.checkpoint_dir_for_height(500);
    assert!(partial_dir.join("EvmState").is_dir());
    assert!(
        !RocksDbShard::EvmState
            .checkpoint_complete_marker_path(&partial_dir)
            .exists()
    );
    assert!(matches!(
        archive_home.scan_checkpoints(),
        Err(ScanError::NoComplete(_))
    ));
    assert!(archive_home.find_checkpoint_at(500).is_none());

    // 2. Live RocksDB 8.1.1 reopens cleanly with 100% of committed height-500 state.
    let dbs = open_all(&live_home);
    let evm = &dbs[&RocksDbShard::EvmState];
    assert_eq!(
        evm.get(evm_key(DbKind::EvmBlocks, 500)).unwrap().as_deref(),
        Some(b"block_500_committed".as_slice())
    );
    assert_eq!(
        evm.get(evm_key(DbKind::EvmStateAccounts, 1))
            .unwrap()
            .as_deref(),
        Some(b"acct_500_committed".as_slice())
    );

    // 3. Retrying checkpoint_evm cleanly removes the stale unmarked EvmState dir,
    //    creates a fresh checkpoint, and publishes CHECKPOINT_COMPLETE_EvmState.
    let snap = checkpoint_evm(&dbs, &archive_home, 500, |_| {}).expect("retry checkpoint 500");
    assert!(snap.marker.expect("published marker").is_ok());
    let cand = archive_home
        .find_checkpoint_at(500)
        .expect("checkpoint 500 discoverable after retry");
    assert_eq!(cand.height, 500);
    drop(dbs);
}

#[test]
fn sigkill_during_restore_preserves_source_checkpoint_and_retry_recovers() {
    let root = TempDir::new("sigkill-restore");
    let live_home = DbHome::new(&root.path().join("live")).expect("live home");
    let archive_home = DbHome::new(&root.path().join("archive")).expect("archive home");
    let restore_dir = root.path().join("restored");
    fs::create_dir_all(live_home.root()).expect("mkdir live");
    fs::create_dir_all(archive_home.root()).expect("mkdir archive");

    // Seed a valid height-100 checkpoint first, then close live DBs.
    {
        let dbs = open_all(&live_home);
        let evm = &dbs[&RocksDbShard::EvmState];
        evm.put(evm_key(DbKind::EvmBlocks, 100), b"block_100_source")
            .expect("put");
        evm.flush().expect("flush");
        let snap = checkpoint_evm(&dbs, &archive_home, 100, |_| {}).expect("ckpt 100");
        assert!(snap.marker.unwrap().is_ok());
    }

    // Kill child mid-restore copy after it wrote a truncated partial CURRENT.
    spawn_and_sigkill_when_ready("sigkill_mid_restore_copy", archive_home.root(), &restore_dir);

    let restore_home = DbHome::new(&restore_dir).expect("restore home");
    assert_eq!(
        fs::read(restore_home.evm_state_dir().join("CURRENT")).expect("partial CURRENT"),
        b"PARTIAL_TRUNCATED"
    );

    // Retry OwnedHome::from_checkpoint: automatically clears stale partial EvmState
    // and completes a valid native RocksDB 8.1.1 restore!
    let cand = archive_home
        .find_checkpoint_at(100)
        .expect("source checkpoint still intact");
    let (owner, writes) = OwnedHome::<true>::from_checkpoint(
        &restore_home,
        &cand,
        CheckpointMode::Zero,
        |p| fs::remove_dir_all(p),
        run_command_checked,
    )
    .expect("retry restore after SIGKILL");
    assert!(writes.height.is_ok());
    let db = owner.open(RocksDbShard::EvmState, None);
    assert_eq!(
        db.get(evm_key(DbKind::EvmBlocks, 100)).unwrap().as_deref(),
        Some(b"block_100_source".as_slice())
    );
}

#[test]
fn checkpoint_refuses_live_overlap_and_corrupt_checkpoint_fails_closed() {
    let root = TempDir::new("safety");
    let live_home = DbHome::new(&root.path().join("live")).expect("live home");
    let archive_home = DbHome::new(&root.path().join("archive")).expect("archive home");
    fs::create_dir_all(live_home.root()).expect("mkdir live");
    fs::create_dir_all(archive_home.root()).expect("mkdir archive");

    let dbs = open_all(&live_home);
    let evm = &dbs[&RocksDbShard::EvmState];
    evm.put(evm_key(DbKind::EvmBlocks, 1), b"live_ok")
        .expect("put");
    evm.flush().expect("flush");

    // Attempting to checkpoint into live_home (overlapping live EvmState) MUST fail.
    let mut staging = Staging::new(live_home.root().to_string_lossy());
    let overlap = checkpoint_evm_staged(&dbs, live_home.root(), &mut staging, &mut publish::execute);
    assert_eq!(
        overlap.expect_err("overlap must be rejected").kind(),
        io::ErrorKind::InvalidInput
    );

    // Take a clean checkpoint, then corrupt its CURRENT file; opening the corrupt
    // checkpoint via NativeShardKvStore MUST fail closed while live DB stays healthy.
    let snap = checkpoint_evm(&dbs, &archive_home, 42, |_| {}).expect("ckpt 42");
    assert!(snap.marker.unwrap().is_ok());
    let ckpt_evm = snap.directory.join("EvmState");
    fs::write(ckpt_evm.join("CURRENT"), b"MANIFEST-CORRUPT\n").expect("corrupt CURRENT");
    assert!(
        NativeShardKvStore::open(&ckpt_evm, RocksDbShard::EvmState).is_err(),
        "corrupted checkpoint CURRENT must fail closed"
    );
    assert_eq!(
        evm.get(evm_key(DbKind::EvmBlocks, 1)).unwrap().as_deref(),
        Some(b"live_ok".as_slice())
    );
}
