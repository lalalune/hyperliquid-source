//! Classify recognized RocksDB data and metadata filename spellings in an offline checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFile {
    Identity,
    Current,
    Lock,
    Manifest,
    MetaDatabase,
    Options,
    Temporary,
    Table,
    Blob,
    Wal { archived: bool },
}

/// Return the file class and numeric ID, not a unique path identity.
///
/// As in RocksDB's parser, the decimal field can use any width and a single
/// leading slash is accepted. OPTIONS accepts a decimal prefix even when
/// more text follows. Preserve each original path when enumerating
/// a directory and check for duplicate class/ID pairs before indexing by them.
pub fn checkpoint_file(name: &str) -> Option<(StorageFile, u64)> {
    use StorageFile::*;
    fn number(s: &str) -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let name = name.strip_prefix('/').unwrap_or(name);
    match name {
        "CURRENT" => return Some((Current, 0)),
        "IDENTITY" => return Some((Identity, 0)),
        "LOCK" => return Some((Lock, 0)),
        _ => {}
    }
    for (prefix, kind) in [("MANIFEST-", Manifest), ("METADB-", MetaDatabase)] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return Some((kind, number(rest)?));
        }
    }
    if let Some(rest) = name.strip_prefix("OPTIONS-") {
        // 0x603f466 consumes a decimal prefix without checking the remainder.
        let kind = if rest.ends_with(".dbtmp") {
            Temporary
        } else {
            Options
        };
        let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
        return Some((kind, number(digits)?));
    }
    let archive = name.strip_prefix("archive/");
    let (n, ext) = archive.unwrap_or(name).split_once('.')?;
    let kind = match (ext, archive.is_some()) {
        ("log", archived) => Wal { archived },
        ("sst" | "ldb", false) => Table,
        ("blob", false) => Blob,
        ("dbtmp", false) => Temporary,
        _ => return None,
    };
    Some((kind, number(n)?))
}

/// Recover the optional (file number, byte size) for the checkpoint inventory
/// from a successful read-only DB listing. The callback receives a canonical
/// basename relative to the DB directory, even if only an alias was listed.
/// A failed size lookup ends recovery without trying an older file.
pub fn read_only_checkpoint_options<'a>(
    names: impl IntoIterator<Item = &'a str>,
    file_size: impl FnOnce(&str) -> std::io::Result<u64>,
) -> std::io::Result<Option<(u64, u64)>> {
    // #115 DBImpl::Recover 0x5e6d87c..0x5e6d93c. GetLiveFilesStorageInfo
    // skips the row when the recovered number is zero (0x5dd1df8).
    let number = names
        .into_iter()
        .filter_map(|name| match checkpoint_file(name) {
            Some((StorageFile::Options, n)) => Some(n),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    if number == 0 {
        return Ok(None);
    }
    let size = file_size(&format!("OPTIONS-{number:06}"))?;
    Ok(Some((number, size)))
}
