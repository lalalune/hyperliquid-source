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
/// leading slash is accepted. Preserve each original path when enumerating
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
        return match rest.strip_suffix(".dbtmp") {
            Some(n) => Some((Temporary, number(n)?)),
            None => Some((Options, number(rest)?)),
        };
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
