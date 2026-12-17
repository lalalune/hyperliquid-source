//! RE-009 restore publication before/after proof. It uses only the legacy
//! entry points, so the same file builds against the base sources and the
//! change: copy it into src/node115-db/tests/ and run `--test base_proof`.
use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome};
use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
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
        "publication-proof-{}-{}",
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

fn copy_only(mut command: Command) -> io::Result<()> {
    assert_eq!(command.get_program(), "cp");
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("cp failed"))
    }
}

fn names(dir: &Path) -> io::Result<Vec<OsString>> {
    let mut names = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

#[test]
fn proof_restore_stages_below_the_home() -> io::Result<()> {
    let (_tree, row, home) = fixture(76);
    let writes = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, copy_only)?;
    writes.marker.unwrap()?;
    writes.height?;
    assert_eq!(fs::read(home.root().join("cp_checkpoint_height"))?, b"76");
    // The staging directory below the base exists and is empty after the moves.
    assert!(names(&home.root().join(STAGING))?.is_empty());
    Ok(())
}

#[test]
fn proof_a_directory_at_the_marker_receives_the_staged_file() -> io::Result<()> {
    let (_tree, row, home) = fixture(79);
    let marker = home
        .checkpoint_dir_for_height(79)
        .join("CHECKPOINT_COMPLETE_EVMSTATE");
    fs::create_dir_all(&marker)?;
    let writes = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, copy_only)?;
    writes.marker.unwrap()?;
    writes.height?;
    let inside = names(&marker)?;
    assert_eq!(inside.len(), 1);
    assert_eq!(fs::read(marker.join(&inside[0]))?, b"");
    Ok(())
}
