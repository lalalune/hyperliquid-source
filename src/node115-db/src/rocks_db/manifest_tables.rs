//! Observable SST inventory from a sequence of complete logical RocksDB MANIFEST records.
use node115_block_handle_codec::decode_varint64;
use std::collections::{BTreeMap, btree_map::Entry};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Table {
    pub family: u32,
    pub level: u32,
    pub file: u64,
    pub bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TableInventory {
    pub tables: Vec<Table>,
    /// Number of already-read edits in an incomplete trailing atomic group.
    pub buffered_edits: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    BadEncoding,
    UnsupportedTag(u32),
    UnsupportedFileField(u32),
    NonDefaultPath(u8),
    InvalidGroup,
    InvalidTableRemoval { family: u32, level: u32, file: u64 },
    DuplicateLiveTable { family: u32, file: u64 },
}

type Tables = BTreeMap<(u32, u64), Table>;

fn number(data: &mut &[u8]) -> Result<u64, ManifestError> {
    let (value, end) = decode_varint64(data, 0).ok_or(ManifestError::BadEncoding)?;
    *data = &data[end..];
    Ok(value)
}

fn number32(data: &mut &[u8]) -> Result<u32, ManifestError> {
    u32::try_from(number(data)?).map_err(|_| ManifestError::BadEncoding)
}

fn field<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], ManifestError> {
    let n = number32(data)? as usize;
    let (value, tail) = data.split_at_checked(n).ok_or(ManifestError::BadEncoding)?;
    *data = tail;
    Ok(value)
}

#[derive(Default)]
struct Edit {
    family: u32,
    drop_family: bool,
    remaining: Option<u32>,
    removed: Vec<(u32, u64)>,
    added: Vec<(u32, u64, u64)>,
}

impl Edit {
    fn read(mut bytes: &[u8]) -> Result<Self, ManifestError> {
        let mut edit = Edit::default();
        while !bytes.is_empty() {
            match number32(&mut bytes)? {
                1 | 201 => {
                    field(&mut bytes)?;
                } // comparator or CF name
                2..=4 | 9 | 10 | 203 => {
                    number(&mut bytes)?;
                }
                5 => {
                    number32(&mut bytes)?;
                    field(&mut bytes)?;
                } // compaction cursor
                6 => edit
                    .removed
                    .push((number32(&mut bytes)?, number(&mut bytes)?)),
                103 => edit.added.push(new_file(&mut bytes)?),
                200 => edit.family = number32(&mut bytes)?,
                202 => edit.drop_family = true,
                300 => edit.remaining = Some(number32(&mut bytes)?),
                // Earlier blob and WAL fields precede their length-delimited encodings.
                tag @ 8194..=8197 => return Err(ManifestError::UnsupportedTag(tag)),
                tag if tag & 8192 != 0 => {
                    field(&mut bytes)?;
                }
                tag => return Err(ManifestError::UnsupportedTag(tag)),
            }
        }
        Ok(edit)
    }

    fn apply(self, tables: &mut Tables) -> Result<(), ManifestError> {
        if self.drop_family {
            tables.retain(|&(family, _), _| family != self.family);
            return Ok(());
        }
        for (level, file) in self.removed {
            match tables.entry((self.family, file)) {
                Entry::Occupied(entry) if entry.get().level == level => {
                    entry.remove();
                }
                _ => {
                    return Err(ManifestError::InvalidTableRemoval {
                        family: self.family,
                        level,
                        file,
                    });
                }
            }
        }
        for (level, file, bytes) in self.added {
            let Entry::Vacant(entry) = tables.entry((self.family, file)) else {
                return Err(ManifestError::DuplicateLiveTable {
                    family: self.family,
                    file,
                });
            };
            entry.insert(Table {
                family: self.family,
                level,
                file,
                bytes,
            });
        }
        Ok(())
    }
}

fn new_file(data: &mut &[u8]) -> Result<(u32, u64, u64), ManifestError> {
    let level = number32(data)?;
    let file = number(data)?;
    let size = number(data)?;
    // Both internal-key bounds include the eight-byte sequence/type trailer.
    if field(data)?.len() < 8 || field(data)?.len() < 8 {
        return Err(ManifestError::BadEncoding);
    }
    number(data)?;
    number(data)?; // smallest and largest sequence numbers
    loop {
        let tag = number32(data)?;
        if tag == 1 {
            break;
        }
        let payload = field(data)?;
        if tag == 65 {
            let [path] = payload else {
                return Err(ManifestError::BadEncoding);
            };
            if *path != 0 {
                return Err(ManifestError::NonDefaultPath(*path));
            }
        } else if tag & 64 != 0 {
            return Err(ManifestError::UnsupportedFileField(tag));
        }
    }
    Ok((level, file, size))
}

/// Replay complete logical MANIFEST payloads, in physical order. The input must start
/// at the manifest's initial snapshot. Completed edits are visible in the returned
/// inventory; an incomplete atomic group at the end has no effect.
pub fn live_tables<'a>(
    records: impl IntoIterator<Item = &'a [u8]>,
) -> Result<TableInventory, ManifestError> {
    let mut tables = Tables::new();
    let mut group = Vec::new();
    let mut expected = None;
    for record in records {
        let edit = Edit::read(record)?;
        match edit.remaining {
            None if expected.is_some() => return Err(ManifestError::InvalidGroup),
            None => edit.apply(&mut tables)?,
            Some(remaining) => {
                if expected.is_some_and(|n| n != remaining) {
                    return Err(ManifestError::InvalidGroup);
                }
                group.push(edit);
                expected = remaining.checked_sub(1);
                if remaining == 0 {
                    for item in group.drain(..) {
                        item.apply(&mut tables)?;
                    }
                }
            }
        }
    }
    let mut tables: Vec<_> = tables.into_values().collect();
    tables.sort_unstable();
    Ok(TableInventory {
        tables,
        buffered_edits: group.len(),
    })
}
