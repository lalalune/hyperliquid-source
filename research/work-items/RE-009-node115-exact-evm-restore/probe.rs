#![forbid(unsafe_code)]
use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome};
use node115_rocksdb_checkpoint::{NativeHub, OwnedHome};
use restore_exact::Current;
use std::{fs, hint::black_box, path::Path};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn scan(home: &NativeHub) -> anyhow::Result<Vec<CheckpointCandidate>> {
    let source = DbHome::new(Path::new(&home.home)).unwrap();
    Ok(source.scan_checkpoints()?)
}
#[path = "../../../src/node115-db/rocksdb-checkpoint/retry.rs"]
mod retry;
mod destination {
    use super::*;
    #[inline(never)]
    pub fn prepare(input: OwnedHome<true>) -> OwnedHome<true> {
        let path = input.path().to_string();
        let exists = Path::new(&path).is_dir();
        node115_db::owned_db_home::OwnedDbDir::initialize_build_mode();
        if exists {
            for shard in [node115_db::rocks_db::RocksDbShard::EvmState] {
                let stale = format!("{path}/{shard}");
                if Path::new(&stale).is_dir() {
                    let _ = retry::remove_stale(&stale);
                }
            }
        }
        input
    }
}
use destination::prepare;
#[inline(never)]
fn restore(
    selected: &CheckpointCandidate,
    input: OwnedHome<true>,
    mode: CheckpointMode,
) -> OwnedHome<true> {
    let home = DbHome::new(Path::new(input.path())).unwrap();
    home.restore_evm_checkpoint(selected, mode, |mut cmd| {
        let result = cmd.output()?;
        if result.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("failed copy"))
        }
    })
    .unwrap();
    input
}
#[inline(never)]
fn exact(live: &Current, height: u64, destination: OwnedHome<true>) -> Current {
    let _saved = live.save(height, None);
    let selected = scan(&live.hub)
        .unwrap()
        .into_iter()
        .find(|row| row.height == height)
        .unwrap();
    let ready = prepare(destination);
    let populated = restore(&selected, ready, CheckpointMode::Zero);
    let hub = populated.into_hub(None);
    Current::load(hub, &selected)
}
fn main() {
    use node115_checkpoint_hash::{cache, rebuild};
    use node115_db::rocks_db::RocksDbShard::EvmState;
    use rocksdb::{Direction, IteratorMode};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    // Keep all three helper signatures visible, including the mode byte.
    black_box(scan as fn(&NativeHub) -> anyhow::Result<Vec<CheckpointCandidate>>);
    black_box(prepare as fn(OwnedHome<true>) -> OwnedHome<true>);
    black_box(
        restore as fn(&CheckpointCandidate, OwnedHome<true>, CheckpointMode) -> OwnedHome<true>,
    );
    let action = black_box(exact as fn(&Current, u64, OwnedHome<true>) -> Current);
    let parent = std::env::args().nth(1).unwrap();
    assert!(Path::new(&parent).is_absolute());
    fs::create_dir(&parent).unwrap();
    let src = format!("{parent}/src");
    let dst = format!("{parent}/dst");
    let original = OwnedHome::<true>::new(src.clone()).into_hub(None);
    let db = &original.dbs[&EvmState];
    let hashes =
        || rebuild(|prefix| db.iterator(IteratorMode::From(prefix, Direction::Forward))).unwrap();
    let new = || Current::new(original.clone(), hashes());
    let reserve = || OwnedHome::<true>::new(dst.clone());
    let dest = Path::new(&dst);
    let copied = dest.join("cp_checkpoint_height");
    let stale = dest.join("EvmState/stale");
    fs::create_dir_all(stale.parent().unwrap()).unwrap();
    fs::write(&stale, b"untouched").unwrap();
    let fail = |height, reason: &str| {
        let owned = reserve();
        let live = new();
        let error = catch_unwind(AssertUnwindSafe(|| action(&live, height, owned)))
            .err()
            .unwrap();
        let text = error
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| error.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(text.contains(reason), "{text}");
        assert!(!copied.exists());
        drop(reserve());
    };
    // A directory at the marker is not a regular file: 0x1505a50 moves the
    // staged empty file into it (2026-12-17), so the row stays incomplete.
    // Save still writes hashes.
    let row = Path::new(&src).join("checkpoint/115");
    let marker = EvmState.checkpoint_complete_marker_path(&row);
    let side = row.join("lt_hashes.json");
    fs::create_dir_all(&marker).unwrap();
    fail(115, "Result::unwrap");
    assert!(scan(&original).is_err());
    assert!(side.is_file());
    assert_eq!(fs::read(&stale).unwrap(), b"untouched");
    db.put(b"version", b"old").unwrap();
    new().save(114, None);
    fail(115, "Option::unwrap");
    assert_eq!(scan(&original).unwrap()[0].height, 114);
    assert_eq!(fs::read(&stale).unwrap(), b"untouched");
    println!(
        "Both scan error and absent height preserved stale files, skipped height writes and released ownership."
    );

    let staged = fs::read_dir(&marker)
        .unwrap()
        .map(|entry| fs::read(entry.unwrap().path()).unwrap())
        .collect::<Vec<_>>();
    assert!(!staged.is_empty() && staged.iter().all(Vec::is_empty));
    fs::remove_dir_all(&marker).unwrap();
    db.put(b"version", b"selected").unwrap();
    db.put([b"Ea".as_slice(), &[1; 20]].concat(), [0x80])
        .unwrap();
    let initial = new();
    initial.save(115, None);
    db.put(b"version", b"newer").unwrap();
    db.put([b"Ea".as_slice(), &[2; 20]].concat(), [0x80])
        .unwrap();
    let live = new();
    live.save(116, None);
    assert_ne!(live.records(), initial.records());
    assert_eq!(
        scan(&original)
            .unwrap()
            .iter()
            .map(|row| row.height)
            .collect::<Vec<_>>(),
        [116, 115, 114]
    );
    fs::write(&side, b"corrupt").unwrap();
    let loaded = action(&live, 115, reserve());
    loaded.check_routes();
    assert_eq!(
        loaded.hub.dbs[&EvmState].get(b"version").unwrap().unwrap(),
        b"selected"
    );
    assert_eq!(fs::read(&copied).unwrap(), b"115");
    assert!(!dest.join("checkpoint").exists());
    assert!(!stale.exists());
    assert_eq!(
        cache::decode(&fs::read(&side).unwrap()).unwrap(),
        live.records()
    );
    assert_eq!(loaded.records(), live.records());
    drop(loaded);
    println!(
        "116, 115, 114 chose 115. Marked shard retained older bytes, save refreshed hashes, mode zero skipped destination checkpoint."
    );

    fs::remove_file(&copied).unwrap();
    fs::write(&stale, b"remove before copy").unwrap();
    fs::rename(row.join("EvmState"), row.join("absent")).unwrap();
    // 0x15028f0 tests the source directory before the destination parent;
    // its error uses the template at 0x438840 (`copy_dir_with_options {}`,
    // lea at 0x1502b04). restore-copy reports it since ec8efcfac9.
    fail(
        115,
        &format!("copy_dir_with_options {}/EvmState", row.display()),
    );
    assert!(!stale.exists());
    assert!(marker.is_file());
    fs::rename(row.join("absent"), row.join("EvmState")).unwrap();
    fs::write(dest.join("EvmState"), b"file").unwrap();
    fail(115, "failed copy");
    assert_eq!(fs::read(dest.join("EvmState")).unwrap(), b"file");
    fs::remove_file(dest.join("EvmState")).unwrap();
    fs::remove_file(&side).unwrap();
    fs::create_dir(&side).unwrap();
    let recovered = action(&live, 115, reserve());
    assert_eq!(recovered.records(), initial.records());
    assert!(side.is_dir());
    assert_eq!(fs::read(&copied).unwrap(), b"115");
    drop(recovered);
    println!(
        "Copy error followed cleanup and allowed immediate retry. Unreadable sidecar rebuilt from the older restored DB."
    );
    for height in [0, u64::MAX] {
        let created = action(&live, height, reserve());
        assert_eq!(created.records(), live.records());
        assert_eq!(
            created.hub.dbs[&EvmState].get(b"version").unwrap().unwrap(),
            b"newer"
        );
        assert_eq!(fs::read_to_string(&copied).unwrap(), height.to_string());
    }
    drop(reserve());
    assert_eq!(db.get(b"version").unwrap().unwrap(), b"newer");
    println!(
        "First-time saves at zero and u64::MAX were discovered and reopened. Live DB still readable."
    );
}
