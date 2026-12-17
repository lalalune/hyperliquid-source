//! Linux x86-64 #115 checkpoint transfer for already selected SST and WAL rows.
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveFile {
    Sst {
        size: u64,
    },
    Wal {
        size: u64,
        /// Position in the original sorted WAL list, before filtering
        /// (0x5dd22af and 0x5dd2ef1).
        last_in_sorted_list: bool,
    },
}

/// Dispatch one checkpoint in inventory order. The caller supplies each file's
/// identity, a hard-link operation returning Linux errno on failure, and a copy
/// operation taking the captured size. Size zero is forwarded unchanged.
///
/// This projects the SST/WAL part of CreateCustomCheckpoint (0x61e5b60).
/// Start a new call only for a new checkpoint. Other row types and publication
/// are outside this operation.
pub fn transfer_live_files<T>(
    files: impl IntoIterator<Item = (T, LiveFile)>,
    mut link: impl FnMut(&T) -> io::Result<()>,
    mut copy: impl FnMut(&T, u64) -> io::Result<()>,
) -> io::Result<()> {
    let mut try_links = true;
    for (file, row) in files {
        let (size, trim) = match row {
            LiveFile::Sst { size } => (size, false),
            LiveFile::Wal {
                size,
                last_in_sorted_list,
            } => (size, last_in_sorted_list),
        };
        if try_links && !trim {
            match link(&file) {
                Ok(()) => continue,
                // PosixFileSystem::LinkFile maps EXDEV and ENOTSUP to
                // NotSupported (0x5ffe292). Only status 3 clears the
                // checkpoint-wide flag at 0x61e638b.
                Err(e) if matches!(e.raw_os_error(), Some(18 | 95)) => try_links = false,
                Err(e) => return Err(e),
            }
        }
        copy(&file, size)?;
    }
    Ok(())
}
