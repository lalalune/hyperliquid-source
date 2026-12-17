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
    let remaining = if selected_size == 0 {
        fs::metadata(path)?.len()
    } else {
        selected_size
    };
    copy_manifest_prefix(&mut input, &mut output, remaining)?;
    drop(output);
    write_checkpoint_current(&private, manifest_number)?;
    Ok(private)
}

fn copy_manifest_prefix(
    input: &mut impl Read,
    output: &mut impl Write,
    mut remaining: u64,
) -> io::Result<()> {
    let mut buffer = [0; 4096];
    while remaining != 0 {
        let limit = remaining.min(buffer.len() as u64) as usize;
        // #115 PosixSequentialFile::Read retries zero-progress EINTR (0x601852f).
        let count = match input.read(&mut buffer[..limit]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "file too small"));
        }
        output.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    struct Reads<const N: usize>(std::array::IntoIter<(usize, io::Result<&'static [u8]>), N>);

    impl<const N: usize> Read for Reads<N> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let (limit, result) = self.0.next().expect("unexpected read");
            assert_eq!(buffer.len(), limit);
            result?.read(buffer)
        }
    }

    #[test]
    fn interrupted_manifest_reads_preserve_the_remaining_limit() {
        let mut input = Reads(
            [
                (5, Err(io::Error::from_raw_os_error(4))),
                (5, Ok(&b"ab"[..])),
                (3, Err(io::Error::from_raw_os_error(4))),
                (3, Err(io::Error::from_raw_os_error(4))),
                (3, Ok(&b"cdef"[..])),
            ]
            .into_iter(),
        );
        let mut output = Vec::new();
        copy_manifest_prefix(&mut input, &mut output, 5).unwrap();
        assert_eq!(output, b"abcde");
    }

    #[test]
    fn manifest_read_error_after_progress_is_terminal() {
        let mut input = Reads(
            [
                (2, Ok(&b"a"[..])),
                (1, Err(io::Error::from_raw_os_error(5))),
            ]
            .into_iter(),
        );
        let mut output = Vec::new();
        let error = copy_manifest_prefix(&mut input, &mut output, 2).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
        assert_eq!(output, b"a");
    }
}
