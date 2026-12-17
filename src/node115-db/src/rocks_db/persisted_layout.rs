//! Selected explicit fields from RocksDB 8.1.1 writer-emitted OPTIONS 1.1 files.
use std::collections::BTreeMap;

#[derive(Debug, Eq, PartialEq)]
pub struct FamilyLayout {
    pub write_buffer_size: u64,
    pub block_size: u64,
    pub block_restart_interval: i32,
    pub format_version: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub enum LayoutError {
    InvalidLine(usize),
    UnsupportedSection(usize),
    Missing(&'static str),
    InvalidValue(&'static str),
    DuplicateSection(usize),
    UnknownFamily(usize),
}

type Settings<'a> = BTreeMap<&'a str, &'a str>;

fn unescape_name(text: &str) -> Option<String> {
    let mut chars = text.chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        result.push(if c == '\\' {
            match chars.next()? {
                'r' => '\r',
                'n' => '\n',
                escaped => escaped,
            }
        } else {
            c
        });
    }
    Some(result)
}

fn required<'a>(fields: &Settings<'a>, key: &'static str) -> Result<&'a str, LayoutError> {
    fields.get(key).copied().ok_or(LayoutError::Missing(key))
}
fn number<T: std::str::FromStr>(fields: &Settings, key: &'static str) -> Result<T, LayoutError> {
    required(fields, key)?
        .parse()
        .map_err(|_| LayoutError::InvalidValue(key))
}

/// Projects the fields needed to interpret a block-based family without inferring missing defaults.
/// Unrelated assignments inside a supported section are ignored.
pub fn read_family_layouts(text: &str) -> Result<BTreeMap<String, FamilyLayout>, LayoutError> {
    let mut version = None;
    let mut db = None;
    let mut families = BTreeMap::<String, Settings>::new();
    let mut tables = BTreeMap::<String, Settings>::new();
    let mut current: Option<&mut Settings> = None;
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        // The source parser checks the immediately preceding byte for an escaped '#'.
        let end = raw
            .match_indices('#')
            .find(|(pos, _)| *pos == 0 || raw.as_bytes()[*pos - 1] != b'\\')
            .map_or(raw.len(), |(pos, _)| pos);
        let line = raw[..end].trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let header = line
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or(LayoutError::InvalidLine(line_no))?;
            current = Some(match header {
                "Version" if version.is_none() => version.insert(Settings::new()),
                "DBOptions" if db.is_none() => db.insert(Settings::new()),
                "DBOptions" | "Version" => return Err(LayoutError::DuplicateSection(line_no)),
                _ => {
                    let (kind, name) = header
                        .split_once('"')
                        .ok_or(LayoutError::UnsupportedSection(line_no))?;
                    let family = name
                        .strip_suffix('"')
                        .and_then(unescape_name)
                        .ok_or(LayoutError::InvalidLine(line_no))?;
                    let target = match kind.trim_ascii() {
                        "CFOptions" => {
                            if families.is_empty() && family != "default" {
                                return Err(LayoutError::UnknownFamily(line_no));
                            }
                            &mut families
                        }
                        "TableOptions/BlockBasedTable" if families.contains_key(&family) => {
                            &mut tables
                        }
                        "TableOptions/BlockBasedTable" => {
                            return Err(LayoutError::UnknownFamily(line_no));
                        }
                        _ => return Err(LayoutError::UnsupportedSection(line_no)),
                    };
                    match target.entry(family) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(Settings::new())
                        }
                        _ => return Err(LayoutError::DuplicateSection(line_no)),
                    }
                }
            });
        } else {
            let (name, value) = line
                .split_once('=')
                .ok_or(LayoutError::InvalidLine(line_no))?;
            let name = name.trim_ascii();
            if name.is_empty() {
                return Err(LayoutError::InvalidLine(line_no));
            }
            current
                .as_deref_mut()
                .ok_or(LayoutError::InvalidLine(line_no))?
                .entry(name)
                .or_insert(value.trim_ascii());
        }
    }
    if required(
        &version.ok_or(LayoutError::Missing("Version"))?,
        "options_file_version",
    )? != "1.1"
    {
        return Err(LayoutError::InvalidValue("options_file_version"));
    }
    if db.is_none() || !families.contains_key("default") {
        return Err(LayoutError::Missing(if db.is_none() {
            "DBOptions"
        } else {
            "default"
        }));
    }
    families
        .into_iter()
        .map(|(name, fields)| {
            if required(&fields, "table_factory")? != "BlockBasedTable" {
                return Err(LayoutError::InvalidValue("table_factory"));
            }
            let table = tables
                .get(&name)
                .ok_or(LayoutError::Missing("TableOptions/BlockBasedTable"))?;
            let layout = FamilyLayout {
                write_buffer_size: number(&fields, "write_buffer_size")?,
                block_size: number(table, "block_size")?,
                block_restart_interval: number(table, "block_restart_interval")?,
                format_version: number(table, "format_version")?,
            };
            // RocksDB 8.1.1 sanitizes these values before the OPTIONS writer sees them.
            if layout.write_buffer_size == 0 {
                return Err(LayoutError::InvalidValue("write_buffer_size"));
            }
            if layout.block_restart_interval < 1 {
                return Err(LayoutError::InvalidValue("block_restart_interval"));
            }
            // The block factory accepts zero but rejects sizes wider than a u32.
            if layout.block_size > u64::from(u32::MAX) {
                return Err(LayoutError::InvalidValue("block_size"));
            }
            // IsSupportedFormatVersion in RocksDB 8.1.1 accepts versions 0 through 5.
            if layout.format_version > 5 {
                return Err(LayoutError::InvalidValue("format_version"));
            }
            Ok((name, layout))
        })
        .collect()
}
