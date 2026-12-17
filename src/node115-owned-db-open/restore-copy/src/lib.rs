#![forbid(unsafe_code)]
//! Directory copies prepared on the node #115 exact-height local restore path.

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

#[allow(dead_code)]
#[path = "../../../node115-base/src/build_mode.rs"]
mod build_mode;
#[path = "../../../node115-base/src/limited_display.rs"]
mod limited_display;
#[path = "../../../node115-base/src/metadata_probe.rs"]
mod metadata_probe;
use limited_display::LimitedDisplay;

fn standalone_mode() {
    let _ = build_mode::cached_arguments();
}

/// Prepare the live home and return the first command on the mode-1 path.
/// The caller supplies the selected historical directory and the already
/// resolved live DB home. Any earlier cleanup belongs to the caller.
/// Returning the command lets an offline caller inspect or run it.
pub fn prepare_first_copy(selected_directory: &Path, live_home: &Path) -> io::Result<Command> {
    prepare_first_copy_with_mode(selected_directory, live_home, standalone_mode)
}

/// Reuse the database owner's argument cache on the live copy path.
pub fn prepare_first_copy_with_mode(
    selected_directory: &Path,
    live_home: &Path,
    initialize: impl Fn(),
) -> io::Result<Command> {
    initialize(); // 0x446827f, before the first lookup even on failure.
    ensure_directory(live_home, &initialize)?;
    prepare_copy(selected_directory, live_home, initialize)
}

/// The second destination includes EvmState. Prepare only its parent before
/// handing the command to the same runner as the first copy.
pub fn prepare_checkpoint_copy(
    selected_directory: &Path,
    checkpoint: &Path,
) -> io::Result<Command> {
    prepare_checkpoint_copy_with_mode(selected_directory, checkpoint, standalone_mode)
}

/// Reuse the database owner's argument cache on the second copy path.
pub fn prepare_checkpoint_copy_with_mode(
    selected_directory: &Path,
    checkpoint: &Path,
    initialize: impl Fn(),
) -> io::Result<Command> {
    prepare_copy(selected_directory, &checkpoint.join("EvmState"), initialize)
}

#[derive(Debug)]
struct DirectoryError(PathBuf, io::Error);

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ensure_dirs {}: {}", self.0.display(), self.1)
    }
}

impl std::error::Error for DirectoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.1)
    }
}

fn ensure_directory(dir: &Path, initialize: impl Fn()) -> io::Result<()> {
    if !metadata_probe::is_dir(dir, initialize) {
        fs::create_dir_all(dir)
            .map_err(|e| io::Error::new(e.kind(), DirectoryError(dir.to_owned(), e)))?;
    }
    Ok(())
}

/// Prepare the destination parent using the fallback at 0x1502169.
pub fn ensure_parent(path: &Path, initialize: impl Fn()) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| dir.to_str().is_some())
        .unwrap_or(path);
    ensure_directory(parent, initialize)
}

/// The regular-file predicate at 0x1500d20 follows symlinks on both reads.
pub use metadata_probe::is_file;

fn prepare_copy(
    selected_directory: &Path,
    destination: &Path,
    initialize: impl Fn(),
) -> io::Result<Command> {
    // The captured formatter appends a literal slash, including when the
    // displayed path already ends in one. Keep that byte in the argv.
    let mut source = selected_directory.as_os_str().to_os_string();
    source.push("/EvmState");
    let source = Path::new(&source);
    if !metadata_probe::is_dir(source, &initialize) {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            LimitedDisplay(format_args!("copy_dir_with_options {}", source.display())).to_string(),
        ));
    }
    ensure_parent(destination, initialize)?;
    let mut command = Command::new("cp");
    command.arg("-al").arg(source).arg(destination);
    Ok(command)
}
