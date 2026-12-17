//! #115 restore publication through 0x15024a0: the marker (0x1505a50) and
//! the copied height (0x422f320) are staged, then published by `mv`.
//! See research/work-items/RE-009-node115-restore-publication-staging.
use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome, Staging, publish};
use std::{
    cell::RefCell,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const STAGING: &str = "tmp/fu_write_string_to_file_tmp";

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(height: u64) -> (Tree, CheckpointCandidate, DbHome) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "publication-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    let selected = root.join("historical row");
    fs::create_dir_all(selected.join("EvmState")).unwrap();
    fs::write(selected.join("EvmState/data"), b"tree").unwrap();
    fs::write(selected.join("lt_hashes.json"), b"[]").unwrap();
    let home = DbHome::new(&root.join("live home")).unwrap();
    let row = CheckpointCandidate {
        height,
        path: selected,
    };
    (Tree(root), row, home)
}

fn staging(home: &DbHome) -> Staging {
    Staging::new(home.root().to_str().unwrap())
}

fn argv(command: &Command) -> Vec<OsString> {
    std::iter::once(command.get_program().to_owned())
        .chain(command.get_args().map(ToOwned::to_owned))
        .collect()
}

fn copy_only(command: Command) -> io::Result<()> {
    assert_eq!(command.get_program(), "cp");
    publish::execute(command)
}

fn names(dir: &Path) -> io::Result<Vec<OsString>> {
    let mut names = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

fn regular_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            regular_files(&entry.path(), out)?;
        } else {
            out.push(entry.path());
        }
    }
    Ok(())
}

#[test]
fn marker_and_height_are_staged_then_moved() -> io::Result<()> {
    let (_tree, row, home) = fixture(77);
    let seen = RefCell::new(Vec::new());
    let record = |command: Command| {
        seen.borrow_mut().push(argv(&command));
        publish::execute(command)
    };
    let writes = home.restore_evm_checkpoint_staged(
        &row,
        CheckpointMode::Checkpoint,
        &mut staging(&home),
        &record,
        &record,
        |_| unreachable!("the sidecar copy succeeds"),
    )?;
    writes.marker.unwrap()?;
    writes.height?;
    let seen = seen.into_inner();
    let programs: Vec<_> = seen.iter().map(|args| args[0].clone()).collect();
    assert_eq!(programs, ["cp", "cp", "mv", "mv"]);
    let dir = home.checkpoint_dir_for_height(77);
    let marker = dir.join("CHECKPOINT_COMPLETE_EVMSTATE");
    let height = home.root().join("cp_checkpoint_height");
    let staging = home.root().join(STAGING);
    for (args, destination) in seen[2..].iter().zip([&marker, &height]) {
        // 0x1502da0 passes exactly "mv", the staged path and the destination.
        assert_eq!(args.len(), 3);
        let staged = Path::new(&args[1]);
        assert_eq!(staged.parent(), Some(staging.as_path()));
        assert_eq!(Path::new(&args[2]), destination);
        assert!(!staged.exists());
    }
    assert_ne!(seen[2][1], seen[3][1]);
    assert_eq!(fs::read(&marker)?, b"");
    assert_eq!(fs::read(&height)?, b"77");
    assert!(names(&staging)?.is_empty());
    // Nothing is ever staged beside a destination.
    let mut files = Vec::new();
    regular_files(home.root(), &mut files)?;
    files.sort();
    assert_eq!(
        files,
        [
            home.root().join("EvmState/data"),
            marker,
            dir.join("EvmState/data"),
            dir.join("lt_hashes.json"),
            height,
        ]
    );
    Ok(())
}

#[test]
fn the_default_entry_points_stage_below_the_home_and_move_themselves() -> io::Result<()> {
    let (_tree, row, home) = fixture(76);
    let writes = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, copy_only)?;
    writes.marker.unwrap()?;
    writes.height?;
    let marker = home
        .checkpoint_dir_for_height(76)
        .join("CHECKPOINT_COMPLETE_EVMSTATE");
    assert_eq!(fs::read(marker)?, b"");
    assert_eq!(fs::read(home.root().join("cp_checkpoint_height"))?, b"76");
    assert!(names(&home.root().join(STAGING))?.is_empty());
    Ok(())
}

#[test]
fn an_interrupted_marker_move_keeps_only_the_staged_file() -> io::Result<()> {
    let (_tree, row, home) = fixture(78);
    let dir = home.checkpoint_dir_for_height(78);
    let marker = dir.join("CHECKPOINT_COMPLETE_EVMSTATE");
    let mut moves = 0;
    let writes = home.restore_evm_checkpoint_staged(
        &row,
        CheckpointMode::Checkpoint,
        &mut staging(&home),
        copy_only,
        |command| {
            moves += 1;
            if moves == 1 {
                return Err(io::Error::other("interrupted mv"));
            }
            publish::execute(command)
        },
        |_| unreachable!("the sidecar copy succeeds"),
    )?;
    // The caller drops this error at 0x446852f and continues.
    let error = writes.marker.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "interrupted mv");
    writes.height?;
    assert_eq!(moves, 2);
    assert!(!marker.exists());
    assert_eq!(names(&dir)?, ["EvmState", "lt_hashes.json"]);
    assert_eq!(fs::read(dir.join("lt_hashes.json"))?, b"[]");
    assert_eq!(fs::read(home.root().join("cp_checkpoint_height"))?, b"78");
    let staging = home.root().join(STAGING);
    let staged = names(&staging)?;
    assert_eq!(staged.len(), 1);
    assert_eq!(fs::read(staging.join(&staged[0]))?, b"");

    // A later restore of the same row finds no regular typed marker and
    // repeats the second copy. Neither that copy preparation nor 0x15028f0
    // tests the existing destination, so cp -al nests the tree inside it.
    fs::remove_dir_all(home.evm_state_dir())?;
    let writes = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, copy_only)?;
    writes.marker.unwrap()?;
    writes.height?;
    assert_eq!(fs::read(&marker)?, b"");
    assert_eq!(fs::read(dir.join("EvmState/data"))?, b"tree");
    assert_eq!(fs::read(dir.join("EvmState/EvmState/data"))?, b"tree");
    assert_eq!(names(&staging)?, staged);
    Ok(())
}

#[test]
fn an_interrupted_height_move_keeps_the_staged_decimal() -> io::Result<()> {
    let (_tree, row, home) = fixture(u64::MAX);
    let writes = home.restore_evm_checkpoint_staged(
        &row,
        CheckpointMode::Zero,
        &mut staging(&home),
        copy_only,
        |_| Err(io::ErrorKind::PermissionDenied.into()),
        |_| unreachable!("zero mode copies no sidecar"),
    )?;
    assert!(writes.marker.is_none());
    assert_eq!(
        writes.height.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!home.root().join("cp_checkpoint_height").exists());
    let staging = home.root().join(STAGING);
    let staged = names(&staging)?;
    assert_eq!(staged.len(), 1);
    assert_eq!(fs::read(staging.join(&staged[0]))?, b"18446744073709551615");
    Ok(())
}

#[test]
fn a_directory_at_the_marker_receives_the_staged_file() -> io::Result<()> {
    let (_tree, row, home) = fixture(79);
    let dir = home.checkpoint_dir_for_height(79);
    let marker = dir.join("CHECKPOINT_COMPLETE_EVMSTATE");
    fs::create_dir_all(&marker)?;
    let writes = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, copy_only)?;
    // 0x1505a50 tests only for a regular file, and mv moves into a directory.
    writes.marker.unwrap()?;
    writes.height?;
    assert!(marker.is_dir());
    let inside = names(&marker)?;
    assert_eq!(inside.len(), 1);
    assert_eq!(fs::read(marker.join(&inside[0]))?, b"");
    assert!(names(&home.root().join(STAGING))?.is_empty());
    // The typed marker is still not a regular file.
    assert!(!marker.is_file());
    Ok(())
}
