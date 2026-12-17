//! Read ordinary per-key-sequence RocksDB WriteBatch payloads from a completed WAL.
// RocksDB packs the value type into the low byte of the internal key trailer.
const MAX_SEQUENCE: u64 = (1 << 56) - 1;

#[derive(Debug, PartialEq, Eq)]
pub struct WriteBatch<'a> {
    pub first_sequence: u64,
    pub mutation_count: u32,
    pub records: Vec<Record<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Record<'a> {
    LogData(&'a [u8]),
    Mutation {
        sequence: u64,
        family: u32,
        operation: Mutation<'a>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Mutation<'a> {
    Put { key: &'a [u8], value: &'a [u8] },
    Delete(&'a [u8]),
    SingleDelete(&'a [u8]),
    Merge { key: &'a [u8], operand: &'a [u8] },
    DeleteRange { start: &'a [u8], end: &'a [u8] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchError {
    Truncated,
    InvalidVarint,
    UnsupportedTag(u8),
    CountMismatch,
    SequenceOverflow,
}

fn varint(input: &mut &[u8]) -> Result<u32, BatchError> {
    let mut value = 0;
    for shift in [0, 7, 14, 21, 28] {
        let (&byte, tail) = input.split_first().ok_or(BatchError::Truncated)?;
        *input = tail;
        if shift == 28 && byte > 15 {
            return Err(BatchError::InvalidVarint);
        }
        value |= u32::from(byte & 0x7f) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    Err(BatchError::InvalidVarint)
}

fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], BatchError> {
    let size = varint(input)? as usize;
    let (bytes, tail) = input.split_at_checked(size).ok_or(BatchError::Truncated)?;
    *input = tail;
    Ok(bytes)
}

impl<'a> WriteBatch<'a> {
    /// Decode a complete logical payload. No partial result is returned on error.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, BatchError> {
        let (header, mut input) = bytes.split_at_checked(12).ok_or(BatchError::Truncated)?;
        let first_sequence = u64::from_le_bytes(header[..8].try_into().unwrap());
        let mutation_count = u32::from_le_bytes(header[8..].try_into().unwrap());
        let mut count = 0_u32;
        let mut records = Vec::new();
        while let Some((&tag, tail)) = input.split_first() {
            input = tail;
            if tag == 0x03 {
                records.push(Record::LogData(field(&mut input)?));
                continue;
            }
            let (family, kind) = match tag {
                0x00 | 0x01 | 0x02 | 0x07 | 0x0f => (0, tag),
                0x04..=0x06 => (varint(&mut input)?, tag - 4),
                0x08 => (varint(&mut input)?, 0x07),
                0x0e => (varint(&mut input)?, 0x0f),
                _ => return Err(BatchError::UnsupportedTag(tag)),
            };
            if count == mutation_count {
                return Err(BatchError::CountMismatch);
            }
            let sequence = first_sequence
                .checked_add(u64::from(count))
                .filter(|&sequence| sequence <= MAX_SEQUENCE)
                .ok_or(BatchError::SequenceOverflow)?;
            let key = field(&mut input)?;
            let operation = match kind {
                0x00 => Mutation::Delete(key),
                0x01 => Mutation::Put {
                    key,
                    value: field(&mut input)?,
                },
                0x02 => Mutation::Merge {
                    key,
                    operand: field(&mut input)?,
                },
                0x07 => Mutation::SingleDelete(key),
                0x0f => Mutation::DeleteRange {
                    start: key,
                    end: field(&mut input)?,
                },
                _ => unreachable!(),
            };
            records.push(Record::Mutation {
                sequence,
                family,
                operation,
            });
            count += 1;
        }
        if count != mutation_count {
            return Err(BatchError::CountMismatch);
        }
        Ok(Self {
            first_sequence,
            mutation_count,
            records,
        })
    }
}
