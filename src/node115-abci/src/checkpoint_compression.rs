//! Read-only preflight and outcome mapping for node #115's local LZ4 stage.
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

const SUFFIX: &str = ".lz4";

/// Source spelling rejected before any output metadata lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlreadyCompressed;

/// Existing regular outputs reach cleanup before a command can be built.
/// Neither variant performs the cleanup or executes a process.
#[derive(Debug)]
pub enum Lz4Preflight {
    Ready(ReadyLz4),
    RemoveRegularOutput(PendingOutputCleanup),
}

#[derive(Debug)]
pub struct PendingOutputCleanup(ReadyLz4);

impl PendingOutputCleanup {
    pub fn output(&self) -> &Path {
        &self.0.output
    }

    /// Consume the caller's cleanup result. No command is available on error.
    pub fn after_unlink(self, result: io::Result<()>) -> io::Result<ReadyLz4> {
        result.map(|()| self.0)
    }
}

#[derive(Debug)]
pub struct ReadyLz4 {
    source: PathBuf,
    output: PathBuf,
    remove_source_on_success: bool,
}

impl ReadyLz4 {
    /// Build the command with literal arguments, without a shell.
    pub fn command(&self) -> Command {
        let mut cmd = Command::new("lz4");
        cmd.args(["-q", "-9"]);
        if self.remove_source_on_success {
            cmd.arg("--rm");
        }
        cmd.arg(&self.source).arg(&self.output);
        cmd
    }

    /// Return the generated output name only after a successful compressor status.
    pub fn finish(self, status: ExitStatus) -> Result<PathBuf, ExitStatus> {
        if status.success() {
            Ok(self.output)
        } else {
            Err(status)
        }
    }
}

/// Append the exact byte suffix and classify the output as it exists now.
///
/// Metadata errors and nonregular outputs do not select unlink. This function
/// makes no directory, removes no files, and does not retry or launch LZ4.
/// The caller owns any operation between preflight and status, including races.
pub fn preflight(
    source: &Path,
    remove_source_on_success: bool,
) -> Result<Lz4Preflight, AlreadyCompressed> {
    if source
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(SUFFIX.as_bytes())
    {
        return Err(AlreadyCompressed);
    }
    let mut output = source.as_os_str().to_os_string();
    output.push(SUFFIX);
    let ready = ReadyLz4 {
        source: source.to_owned(),
        output: output.into(),
        remove_source_on_success,
    };
    if ready.output.is_file() {
        Ok(Lz4Preflight::RemoveRegularOutput(PendingOutputCleanup(
            ready,
        )))
    } else {
        Ok(Lz4Preflight::Ready(ready))
    }
}
