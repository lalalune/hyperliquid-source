//! Read and write the manifest pointer in a RocksDB checkpoint.
use std::{fs, io, path::Path};

/// Materialize the captured manifest number in an existing private checkpoint
/// directory. This models the file contents only, without RocksDB durability
/// or publication. The descriptor itself is a separate checkpoint entry.
pub fn write_checkpoint_current(directory: &Path, manifest_number: u64) -> io::Result<()> {
    // #115 0x5dd1b29 builds the name before the CURRENT row. CreateFile's
    // Append runs on a fresh, truncating POSIX writer (0x6000481).
    fs::write(
        directory.join("CURRENT"),
        format!("MANIFEST-{manifest_number:06}\n"),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum CurrentError {
    MissingNewline,
    InvalidDescriptor,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ManifestRef<'a> {
    /// Validated relative filename, including the original decimal padding.
    pub basename: &'a str,
    pub number: u64,
}

/// Reads the pointer only. The caller can join the basename to the database directory.
pub fn current_manifest(contents: &[u8]) -> Result<ManifestRef<'_>, CurrentError> {
    let line = contents
        .strip_suffix(b"\n")
        .ok_or(CurrentError::MissingNewline)?;
    // ParseFileName accepts one leading slash. Treat it as part of the on-disk
    // spelling, never as an absolute path supplied to the filesystem.
    let name = line.strip_prefix(b"/").unwrap_or(line);
    let digits = name
        .strip_prefix(b"MANIFEST-")
        .ok_or(CurrentError::InvalidDescriptor)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(CurrentError::InvalidDescriptor);
    }
    let basename = std::str::from_utf8(name).map_err(|_| CurrentError::InvalidDescriptor)?;
    let number = digits
        .iter()
        .try_fold(0u64, |n, &b| {
            n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        })
        .ok_or(CurrentError::InvalidDescriptor)?;
    Ok(ManifestRef { basename, number })
}
