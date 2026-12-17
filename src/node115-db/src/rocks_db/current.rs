//! Read and write the manifest pointer in a RocksDB checkpoint.
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

fn descriptor_name(number: u64) -> String {
    format!("MANIFEST-{number:06}")
}

/// Stage just the MANIFEST and CURRENT rows of an offline checkpoint.
/// Supply the selected number and length together, and a disjoint, unpublished
/// shard path with a fresh staging location. The caller owns the private tree
/// even on failure. This does not sync, publish or remove any directories.
pub fn stage_checkpoint_manifest(
    source: &Path,
    checkpoint_shard: &str,
    manifest_number: u64,
    selected_size: u64,
) -> io::Result<PathBuf> {
    // Both callbacks capture the same private directory (0x61e7324, 0x61e738b).
    let shard = checkpoint_shard.trim_end_matches('/');
    if shard.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let private = PathBuf::from(format!("{shard}.tmp"));
    fs::create_dir(&private)?;

    let name = descriptor_name(manifest_number);
    let mut output = fs::File::create(private.join(&name))?;
    let path = source.join(name);
    let mut input = fs::File::open(&path)?;
    // CopyFile queries the source path only for a zero limit (0x603afde).
    let mut remaining = if selected_size == 0 {
        fs::metadata(path)?.len()
    } else {
        selected_size
    };
    let mut buffer = [0; 4096];
    while remaining != 0 {
        let limit = remaining.min(buffer.len() as u64) as usize;
        let count = input.read(&mut buffer[..limit])?;
        if count == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "file too small"));
        }
        output.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    drop(output);
    write_checkpoint_current(&private, manifest_number)?;
    Ok(private)
}

/// Materialize the captured manifest number in an existing private checkpoint
/// directory. This models the file contents only, without RocksDB durability
/// or publication. The descriptor itself is a separate checkpoint entry.
pub fn write_checkpoint_current(directory: &Path, manifest_number: u64) -> io::Result<()> {
    // #115 0x5dd1b29 builds the name before the CURRENT row. CreateFile's
    // Append runs on a fresh, truncating POSIX writer (0x6000481).
    fs::write(
        directory.join("CURRENT"),
        format!("{}\n", descriptor_name(manifest_number)),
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
