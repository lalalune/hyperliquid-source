#![forbid(unsafe_code)]
//! Directory copies prepared on the node #115 exact-height local restore path.

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Prepare the live home and return the first command on the mode-1 path.
/// The caller supplies the selected historical directory and the already
/// resolved live DB home. Any earlier cleanup belongs to the caller.
/// Returning the command lets an offline caller inspect or run it.
pub fn prepare_first_copy(selected_directory: &Path, live_home: &Path) -> io::Result<Command> {
    prepare_directory(live_home)?;

    prepare_copy(selected_directory, live_home)
}

/// The second destination includes EvmState. Prepare only its parent before
/// handing the command to the same runner as the first copy.
pub fn prepare_checkpoint_copy(
    selected_directory: &Path,
    checkpoint: &Path,
) -> io::Result<Command> {
    let command = prepare_copy(selected_directory, &checkpoint.join("EvmState"))?;
    prepare_directory(checkpoint)?;
    Ok(command)
}

// Both creation failures reach the same formatter at 0x1500b90.
fn prepare_directory(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir)
        .map_err(|error| io::Error::new(error.kind(), DirectoryError(dir.to_owned(), error)))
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

fn prepare_copy(selected_directory: &Path, destination: &Path) -> io::Result<Command> {
    // The captured formatter appends a literal slash, including when the
    // displayed path already ends in one. Keep that byte in the argv.
    let mut source = selected_directory.as_os_str().to_os_string();
    source.push("/EvmState");
    if !Path::new(&source).is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "checkpoint EvmState directory unavailable",
        ));
    }
    let mut command = Command::new("cp");
    command.arg("-al").arg(source).arg(destination);
    Ok(command)
}
