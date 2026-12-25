//! A bytewise Get in one block-based SST. Index separators, point keys
//! and range tombstones have different sequence rules in #115.
use super::super::index_policy::IndexKind;
use super::super::range_deletions::{RangeError, covering_sequence, decode_range_deletions};
use super::dictionary::precedes;
use super::hash::data_layout;
use super::{
    BlockHandle, ContentsError, IndexLookupError, OfflineBlockReader, PropertyError,
    TableBlockError, TableFooter, index, properties,
};
use std::cmp::{Ordering, Reverse};

const MAX_SEQUENCE: u64 = u64::MAX >> 8;

#[derive(Debug, Eq, PartialEq)]
pub enum LookupError {
    Table(TableBlockError),
    Properties(PropertyError),
    Index(IndexLookupError),
    Range(RangeError),
    InvalidLayout,
    InvalidSequence,
    InvalidData,
    InvalidOrder,
    UnsupportedValueType(u8),
    Allocation,
}

impl From<TableBlockError> for LookupError {
    fn from(error: TableBlockError) -> Self {
        Self::Table(error)
    }
}

/// First point record at or below the requested snapshot. A stored value
/// can be empty. A deletion stops the search for an older value.
#[derive(Debug, Eq, PartialEq)]
pub enum Point<V = Vec<u8>> {
    Missing,
    Value { sequence: u64, value: V },
    Deletion { sequence: u64, single: bool },
}

#[derive(Debug, Eq, PartialEq)]
pub struct TableLookup {
    pub point: Point,
    /// Greatest visible covering sequence, or zero if none. A caller
    /// consulting older files also needs this when the point is missing.
    pub covering_sequence: u64,
}

impl TableLookup {
    /// Apply this table's range tombstones to its point. An equal sequence
    /// does not hide a value. A range with no visible point leaves a miss.
    pub fn visible(&self) -> Point<&[u8]> {
        match &self.point {
            Point::Missing => Point::Missing,
            Point::Value { sequence, value } if *sequence >= self.covering_sequence => {
                Point::Value {
                    sequence: *sequence,
                    value,
                }
            }
            Point::Deletion { sequence, single } if *sequence >= self.covering_sequence => {
                Point::Deletion {
                    sequence: *sequence,
                    single: *single,
                }
            }
            _ => Point::Deletion {
                sequence: self.covering_sequence,
                single: false,
            },
        }
    }
}

fn data_error(e: IndexLookupError) -> LookupError {
    match e {
        IndexLookupError::InvalidOrder => LookupError::InvalidOrder,
        IndexLookupError::Allocation => LookupError::Allocation,
        _ => LookupError::InvalidData,
    }
}

// Return None only after exhausting the block before reaching the seek
// key. A greater user is a definitive miss. Validate the complete block
// even when a point is found. One buffer suffices for all prefix keys.
fn seek(
    block: &[u8],
    key: &mut Vec<u8>,
    user: &[u8],
    snapshot: u64,
    global: Option<u64>,
) -> Result<Option<Point>, LookupError> {
    use LookupError::InvalidData;
    let (body, directory) = data_layout(block).ok_or(InvalidData)?;
    let mut offsets = directory
        .chunks_exact(4)
        .map(|o| u32::from_le_bytes(o.try_into().unwrap()) as usize)
        .peekable();
    if offsets.peek() != Some(&0) || body.is_empty() {
        return Err(InvalidData);
    }
    let mut rest = body;
    let mut found = None;
    let mut common = 0;
    while !rest.is_empty() {
        let at = body.len() - rest.len();
        let shared = index::length(&mut rest).map_err(data_error)?;
        let unshared = index::length(&mut rest).map_err(data_error)?;
        let size = index::length(&mut rest).map_err(data_error)?;
        if offsets.peek() == Some(&at) {
            if shared != 0 {
                return Err(InvalidData);
            }
            offsets.next();
        }
        let (suffix, rem) = rest.split_at_checked(unshared).ok_or(InvalidData)?;
        let (value, rem) = rem.split_at_checked(size).ok_or(InvalidData)?;
        rest = rem;
        if offsets
            .peek()
            .is_some_and(|&off| off < body.len() - rest.len())
        {
            return Err(InvalidData);
        }
        let initial = key.is_empty();
        let (current, Reverse(trailer)) =
            index::advance(key, shared, suffix, true, initial, None).map_err(data_error)?;
        let ty = trailer as u8;
        match ty {
            0 | 7 if !value.is_empty() => return Err(InvalidData),
            0 | 1 | 7 => {}
            _ => return Err(LookupError::UnsupportedValueType(ty)),
        }
        if found.is_some() {
            continue;
        }
        let sequence = global.unwrap_or(trailer >> 8);
        // Shared bytes can extend into a sequence trailer. Only reuse
        // the part already compared equal in both user keys.
        common = common.min(shared).min(current.len());
        common += current[common..]
            .iter()
            .zip(&user[common..])
            .take_while(|(a, b)| a == b)
            .count();
        match current[common..].cmp(&user[common..]) {
            Ordering::Less => {}
            Ordering::Greater => found = Some(Point::Missing),
            Ordering::Equal if sequence > snapshot => {}
            Ordering::Equal if ty == 1 => {
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(size)
                    .map_err(|_| LookupError::Allocation)?;
                bytes.extend_from_slice(value);
                found = Some(Point::Value {
                    sequence,
                    value: bytes,
                });
            }
            Ordering::Equal => {
                found = Some(Point::Deletion {
                    sequence,
                    single: ty == 7,
                });
            }
        }
    }
    if offsets.next().is_some() {
        return Err(InvalidData);
    }
    Ok(found)
}

fn bound(handle: BlockHandle, limit: usize) -> Result<(), LookupError> {
    let size = usize::try_from(handle.size).map_err(|_| LookupError::InvalidLayout)?;
    if size > limit {
        return Err(TableBlockError::Contents(ContentsError::OutputLimit { size, limit }).into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ReadAt {
    point: u64,
    range: u64,
}

impl ReadAt {
    fn at(snapshot: u64) -> Self {
        Self {
            point: snapshot,
            range: snapshot,
        }
    }
    fn latest(published: u64) -> Self {
        Self {
            point: published,
            range: MAX_SEQUENCE,
        }
    }
}

impl OfflineBlockReader<'_> {
    /// Search one complete, timestamp-free bytewise SST (formats 0 through
    /// 5). Supports total-order seeks in binary, hash and partitioned indexes,
    /// plain values, deletions, single deletions and range deletions. Returns an
    /// error on unsupported point types in the data blocks inspected.
    ///
    /// Use the largest sequence recorded for this file in version metadata
    /// when known, otherwise None. It can assign an external SST's sequence.
    /// The limit applies separately to each decoded block and to dictionary
    /// and metadata payloads. Only records used by this read are verified
    /// according to the footer checksum policy. Filter blocks are skipped.
    pub fn lookup_table(
        &self,
        user_key: &[u8],
        snapshot: u64,
        largest_seqno: Option<u64>,
        limit: usize,
    ) -> Result<TableLookup, LookupError> {
        self.lookup(user_key, ReadAt::at(snapshot), largest_seqno, limit, |_| {})
    }

    /// Read with the default null ReadOptions snapshot. #115 builds a
    /// point lookup key at the last published sequence. The range
    /// iterator independently defaults to the maximum at 0x60fcefe.
    /// Supply the published sequence from the same version as this file.
    pub fn lookup_table_latest(
        &self,
        user_key: &[u8],
        last_published: u64,
        largest_seqno: Option<u64>,
        limit: usize,
    ) -> Result<TableLookup, LookupError> {
        self.lookup(
            user_key,
            ReadAt::latest(last_published),
            largest_seqno,
            limit,
            |_| {},
        )
    }

    fn lookup(
        &self,
        user_key: &[u8],
        at: ReadAt,
        largest_seqno: Option<u64>,
        limit: usize,
        mut observe: impl FnMut(BlockHandle),
    ) -> Result<TableLookup, LookupError> {
        let snapshot = at.point;
        if snapshot > MAX_SEQUENCE || largest_seqno.is_some_and(|n| n > MAX_SEQUENCE) {
            return Err(LookupError::InvalidSequence);
        }
        let footer =
            TableFooter::read_block_based(self.backing).map_err(TableBlockError::Footer)?;
        bound(footer.metaindex, limit)?;
        let meta = self.table_metadata(&footer)?;
        let props = meta.properties()?;
        let dict = meta.dictionary()?;
        let ranges = meta.ranges()?;
        let policy = properties::read(self, &footer, props, largest_seqno, limit)
            .map_err(LookupError::Properties)?;
        let (prefixes, hash_metadata) = if policy.index.kind == IndexKind::Hash
            && policy.known_prefix
            && let Some((keys, info)) = meta.hash_parts()
        {
            (Some(keys), Some(info))
        } else {
            (None, None)
        };
        let handles = [
            Some(footer.index),
            props,
            dict,
            ranges,
            prefixes,
            hash_metadata,
        ];
        let mut data_end = footer.metaindex.offset;
        for (i, &handle) in handles.iter().enumerate() {
            let Some(h) = handle else { continue };
            if h.size == 0
                || !precedes(h, footer.metaindex)
                || handles[..i]
                    .iter()
                    .flatten()
                    .any(|&other| !precedes(other, h) && !precedes(h, other))
            {
                return Err(LookupError::InvalidLayout);
            }
            data_end = data_end.min(h.offset);
        }
        if let Some(h) = dict {
            bound(h, limit)?;
        }
        if let Some(keys) = prefixes {
            // Recognized prefix transforms open the prefixes block. An
            // unavailable metadata array still permits ordered search.
            self.read_checked_block_contents(keys, limit)?;
        }
        let mut covering = 0;
        if let Some(handle) = ranges {
            let block = self.read_checked_block_contents(handle, limit)?;
            let mut rows = decode_range_deletions(&block).map_err(LookupError::Range)?;
            if rows.windows(2).any(|r| {
                (r[0].start, Reverse(r[0].sequence)) >= (r[1].start, Reverse(r[1].sequence))
            }) {
                return Err(LookupError::InvalidOrder);
            }
            if let Some(sequence) = policy.global_seqno {
                for row in &mut rows {
                    row.sequence = sequence;
                }
            }
            covering = covering_sequence(&rows, user_key, at.range).unwrap_or(0);
        }
        let index = self.read_checked_block_contents(footer.index, limit)?;
        let mut key = Vec::new();
        let mut result = Ok(None);
        // Total-order seeking ignores the prefix hints. A hash index's
        // ordered base has the same separators and handles as Binary.
        let mut ordered = policy.index;
        if ordered.kind == IndexKind::Hash {
            ordered.kind = IndexKind::Binary;
        }
        let visit = |handle| {
            observe(handle);
            result = self
                .read_table_data_block(handle, limit)
                .map_err(LookupError::Table)
                .and_then(|data| seek(&data, &mut key, user_key, snapshot, policy.global_seqno));
            matches!(result, Ok(None))
        };
        if ordered.kind == IndexKind::Partitioned {
            super::partition::visit(
                self, &index, ordered, user_key, snapshot, data_end, limit, visit,
            )?;
        } else {
            index::visit_index_handles(&index, ordered, user_key, snapshot, data_end, visit)
                .map_err(LookupError::Index)?;
        }
        Ok(TableLookup {
            point: result?.unwrap_or(Point::Missing),
            covering_sequence: covering,
        })
    }
}

#[cfg(test)]
mod tests;
