//! Resolve the manifest named by the contents of a RocksDB CURRENT file.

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
