//! Properties consumed by the offline bytewise point reader. #115 selects
//! these in ReadPropertiesBlock (0x61051d0) after reading the metaindex.
use super::super::index_policy::{IndexPolicy, PolicyError};
use super::{BlockHandle, OfflineBlockReader, StoredBlockError, TableFooter};
use node115_block_handle_codec::decode_varint64;

const USER: &[u8] = b"rocksdb.index.key.is.user.key";
const DELTA: &[u8] = b"rocksdb.index.value.is.delta.encoded";
const KIND: &[u8] = b"rocksdb.block.based.table.index.type";
const COMPARATOR: &[u8] = b"rocksdb.comparator";
const VERSION: &[u8] = b"rocksdb.external_sst_file.version";
const SEQUENCE: &[u8] = b"rocksdb.external_sst_file.global_seqno";
const MAX_SEQUENCE: u64 = (1_u64 << 56) - 1;

#[derive(Debug, Eq, PartialEq)]
pub enum PropertyError {
    InvalidHandle,
    Stored(StoredBlockError),
    Compressed(u8),
    MalformedBlock,
    Unsorted,
    ShortField,
    UnsupportedComparator,
    Index(PolicyError),
    InvalidExternalVersion,
    InvalidSequence,
    Limit { size: usize, limit: usize },
    Allocation,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct PointProperties {
    pub(super) index: IndexPolicy,
    /// Open reconstructed a built-in table prefix. Get still uses total order.
    pub(super) known_prefix: bool,
    /// Applies to data keys and any first key inside an index value.
    /// An index separator itself keeps the sequence stored on disk.
    pub(super) global_seqno: Option<u64>,
}

#[derive(Default)]
struct Fields<'a> {
    user: Option<&'a [u8]>,
    delta: Option<&'a [u8]>,
    kind: Option<&'a [u8]>,
    prefix: Option<&'a [u8]>,
    comparator: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
    sequence: Option<&'a [u8]>,
    sequence_offset: usize,
}

// The built-in SST writer stores a direct transform ID. The registry can
// also accept a Configurable options map. Borrow only its last "id" value.
fn extractor_id(mut name: &[u8]) -> Option<&[u8]> {
    if !name.contains(&b'=') {
        return Some(name);
    }
    name = name.trim_ascii();
    while let [b'{', inner @ .., b'}'] = name {
        name = inner.trim_ascii();
    }
    let mut id = None;
    while !name.is_empty() {
        let end = name
            .iter()
            .position(|&c| matches!(c, b'=' | b'{' | b'}' | b';'))?;
        let key = name[..end].trim_ascii();
        if key.is_empty() || name[end] != b'=' {
            return None;
        }
        name = name[end + 1..].trim_ascii_start();
        let value;
        if let Some(rest) = name.strip_prefix(b"{") {
            let mut depth = 1usize;
            let end = rest.iter().position(|&c| {
                match c {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })?;
            value = &rest[..end];
            name = rest[end + 1..].trim_ascii_start();
        } else {
            let end = name.iter().position(|&c| c == b';').unwrap_or(name.len());
            (value, name) = name.split_at(end);
        }
        if key == b"id" {
            id = Some(value.trim_ascii());
        }
        if !name.is_empty() {
            name = name.strip_prefix(b";")?;
        }
    }
    id
}

// No custom registry or caller prefix. Open uses the resulting pointer,
// including when construction succeeds but a later option is rejected.
fn known_prefix(name: &[u8]) -> bool {
    let Some(id) = extractor_id(name) else {
        return false;
    };
    if id == b"rocksdb.Noop" {
        return true;
    }
    [
        b"rocksdb.FixedPrefix.".as_slice(),
        b"rocksdb.CappedPrefix.",
        b"fixed:",
        b"capped:",
    ]
    .iter()
    .any(|prefix| {
        let Some(n) = id.strip_prefix(*prefix) else {
            return false;
        };
        // PatternEntry allows '-' and digits, followed by stoull.
        let digits = n.strip_prefix(b"-").unwrap_or(n);
        !digits.is_empty()
            && digits.iter().all(u8::is_ascii_digit)
            && std::str::from_utf8(digits).is_ok_and(|n| n.parse::<u64>().is_ok())
    })
}

impl Fields<'_> {
    fn resolve(self, largest: Option<u64>) -> Result<PointProperties, PropertyError> {
        if self
            .comparator
            .is_some_and(|name| name != b"leveldb.BytewiseComparator")
        {
            return Err(PropertyError::UnsupportedComparator);
        }
        // The helper consumes the first varint, skipping malformed numeric
        // fields. Keep the standalone policy parser's stricter API intact.
        fn numeric(raw: &[u8]) -> Option<&[u8]> {
            decode_varint64(raw, 0).map(|(_, used)| &raw[..used])
        }
        let kind = self.kind.map(fixed::<4>).transpose()?.map(|bytes| {
            // #115 stores the result of DecodeFixed32 in a byte at 0x6105412.
            u32::from(bytes[0]).to_le_bytes()
        });
        let index = IndexPolicy::from_properties(
            [
                self.user.and_then(numeric).map(|v| (USER, v)),
                self.delta.and_then(numeric).map(|v| (DELTA, v)),
                kind.as_ref().map(|v| (KIND, &v[..])),
            ]
            .into_iter()
            .flatten(),
        )
        .map_err(PropertyError::Index)?;
        let version = self
            .version
            .map(fixed::<4>)
            .transpose()?
            .map(u32::from_le_bytes);
        let global_seqno = match version {
            None | Some(1) if self.sequence.is_none() => None,
            None | Some(0 | 1) => return Err(PropertyError::InvalidExternalVersion),
            Some(_) => {
                let mut value = self
                    .sequence
                    .map(fixed::<8>)
                    .transpose()?
                    .map(u64::from_le_bytes)
                    .unwrap_or(0);
                if let Some(known) = largest.filter(|&n| n < MAX_SEQUENCE) {
                    if value != 0 && value != known {
                        return Err(PropertyError::InvalidSequence);
                    }
                    value = known;
                }
                if value > MAX_SEQUENCE {
                    return Err(PropertyError::InvalidSequence);
                }
                Some(value)
            }
        };
        Ok(PointProperties {
            index,
            known_prefix: self.prefix.is_some_and(known_prefix),
            global_seqno,
        })
    }
}

fn fixed<const N: usize>(raw: &[u8]) -> Result<[u8; N], PropertyError> {
    raw.first_chunk().copied().ok_or(PropertyError::ShortField)
}

fn length(input: &mut &[u8]) -> Result<usize, PropertyError> {
    let (n, used) =
        decode_varint64(&input[..input.len().min(5)], 0).ok_or(PropertyError::MalformedBlock)?;
    *input = &input[used..];
    Ok(u32::try_from(n).map_err(|_| PropertyError::MalformedBlock)? as usize)
}

// The writer normally uses a single restart. Validate the entire directory
// without allocating an array proportional to an untrusted restart count.
fn parse(payload: &[u8]) -> Result<Fields<'_>, PropertyError> {
    use PropertyError::MalformedBlock;
    let (body, tail) = payload.split_last_chunk::<4>().ok_or(MalformedBlock)?;
    let count = u32::from_le_bytes(*tail);
    if count == 0 || count & 0x8000_0000 != 0 {
        return Err(MalformedBlock);
    }
    let bytes = (count as usize).checked_mul(4).ok_or(MalformedBlock)?;
    let size = body.len().checked_sub(bytes).ok_or(MalformedBlock)?;
    let (mut entries, directory) = body.split_at(size);
    let mut offsets = directory
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()) as usize)
        .peekable();
    if offsets.peek() != Some(&0) {
        return Err(MalformedBlock);
    }
    let mut fields = Fields::default();
    if size == 0 && count == 1 {
        return Ok(fields);
    }
    let mut key = Vec::new();
    while !entries.is_empty() {
        let pos = size - entries.len();
        let shared = length(&mut entries)?;
        let suffix = length(&mut entries)?;
        let value = length(&mut entries)?;
        if offsets.peek().is_some_and(|&at| at <= pos)
            && (offsets.next() != Some(pos) || shared != 0)
        {
            return Err(MalformedBlock);
        }
        let (suffix, rest) = entries.split_at_checked(suffix).ok_or(MalformedBlock)?;
        let (value, rest) = rest.split_at_checked(value).ok_or(MalformedBlock)?;
        // Both keys share the first 'shared' bytes. Comparing only their
        // tails keeps long repeated prefixes linear in the encoded input.
        let old_tail = key.get(shared..).ok_or(MalformedBlock)?;
        if pos != 0 && old_tail >= suffix {
            return Err(PropertyError::Unsorted);
        }
        key.truncate(shared);
        let need = shared
            .checked_add(suffix.len())
            .filter(|&n| n <= size)
            .ok_or(MalformedBlock)?;
        if need > key.capacity() {
            let target = key.capacity().saturating_mul(2).max(64).max(need).min(size);
            key.try_reserve_exact(target - key.len())
                .map_err(|_| PropertyError::Allocation)?;
        }
        key.extend_from_slice(suffix);
        match key.as_slice() {
            USER => fields.user = Some(value),
            DELTA => fields.delta = Some(value),
            KIND => fields.kind = Some(value),
            b"rocksdb.prefix.extractor.name" => fields.prefix = Some(value),
            COMPARATOR => fields.comparator = Some(value),
            VERSION => fields.version = Some(value),
            SEQUENCE => {
                fields.sequence_offset = size - rest.len() - value.len();
                fields.sequence = Some(value);
            }
            _ => {}
        }
        entries = rest;
    }
    if offsets.next().is_some() {
        return Err(MalformedBlock);
    }
    Ok(fields)
}

/// Pass the selected properties handle, not the data or index handle.
/// The standalone reader uses None for an unknown largest file sequence.
/// Limit bounds the payload and the one reusable key. A checksum retry
/// can require one payload copy plus its trailer after that key is dropped.
pub(super) fn read(
    reader: &OfflineBlockReader<'_>,
    footer: &TableFooter,
    handle: Option<BlockHandle>,
    largest_seqno: Option<u64>,
    limit: usize,
) -> Result<PointProperties, PropertyError> {
    use PropertyError::{InvalidHandle, Stored};
    let Some(handle) = handle.filter(|h| h.offset != 0 || h.size != 0) else {
        return Fields::default().resolve(largest_seqno);
    };
    let size = usize::try_from(handle.size).map_err(|_| InvalidHandle)?;
    if size > limit {
        return Err(PropertyError::Limit { size, limit });
    }
    let full = handle.size.checked_add(5).ok_or(InvalidHandle)?;
    if handle.offset.checked_add(full).ok_or(InvalidHandle)? > footer.metaindex.offset {
        return Err(InvalidHandle);
    }
    let frame = reader
        .read_handle(BlockHandle {
            size: full,
            ..handle
        })
        .map_err(|_| InvalidHandle)?;
    if frame[size] != 0 {
        return Err(PropertyError::Compressed(frame[size]));
    }
    let fields = parse(&frame[..size])?;
    match (
        reader.read_stored_block(handle, footer.checksum_type),
        fields.sequence,
    ) {
        (Ok(_), _) => {}
        (Err(StoredBlockError::ChecksumMismatch { .. }), Some(seq)) => {
            // Ingestion can patch the eight-byte sequence without resealing
            // the block. Verify a private zeroed copy, retain the live value.
            let _ = fixed::<8>(seq)?;
            let offset = fields.sequence_offset;
            let mut original = Vec::new();
            original
                .try_reserve_exact(frame.len())
                .map_err(|_| PropertyError::Allocation)?;
            original.extend_from_slice(frame);
            original[offset..offset + 8].fill(0);
            OfflineBlockReader::new(&original)
                .read_stored_block(
                    BlockHandle {
                        offset: 0,
                        size: handle.size,
                    },
                    footer.checksum_type,
                )
                .map_err(Stored)?;
        }
        (Err(e), _) => return Err(Stored(e)),
    }
    fields.resolve(largest_seqno)
}

#[cfg(test)]
mod tests {
    use super::super::super::index_policy::IndexKind;
    use super::*;

    #[test]
    fn absence_and_an_explicit_zero_are_different() {
        assert_eq!(
            Fields::default().resolve(Some(42)).unwrap().global_seqno,
            None
        );
        let version = 2u32.to_le_bytes();
        for (largest, expected) in [(None, 0), (Some(42), 42), (Some(MAX_SEQUENCE), 0)] {
            let fields = Fields {
                version: Some(&version),
                ..Fields::default()
            };
            assert_eq!(
                fields.resolve(largest).unwrap().global_seqno,
                Some(expected)
            );
        }
        let fields = Fields {
            version: Some(&version),
            sequence: Some(&41u64.to_le_bytes()),
            ..Fields::default()
        };
        assert_eq!(
            fields.resolve(Some(42)),
            Err(PropertyError::InvalidSequence)
        );
    }

    #[test]
    fn only_the_consumed_prefix_selects_the_index_policy() {
        let p = Fields {
            user: Some(&[0x80]),
            delta: Some(&[1, 0]),
            kind: Some(&[3, 1, 0, 0, 7]),
            ..Fields::default()
        }
        .resolve(None)
        .unwrap();
        assert_eq!(p.index.kind, IndexKind::BinaryWithFirstKey);
        assert!(p.index.includes_sequence && !p.index.full_values);
    }

    #[test]
    fn restart_may_not_carry_a_prefix() {
        // Property names "a" and "ab" share one byte.
        let mut entries = vec![0, 1, 0, b'a', 1, 1, 0, b'b'];
        entries.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        assert!(parse(&entries).is_ok());
        entries.truncate(12);
        entries.extend_from_slice(&[4, 0, 0, 0, 2, 0, 0, 0]);
        assert!(matches!(
            parse(&entries),
            Err(PropertyError::MalformedBlock)
        ));
    }
}
