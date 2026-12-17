#![no_std]

//! Conditional node #115 nonce text values, not the original parser ABI.
//!
//! The accepted prefix is a bracketed sequence of canonical decimal u64s,
//! separated by commas and optionally bytes 09, 0a, 0d and 20. The complete
//! sequence must be strictly increasing. Trailing input remains unconsumed.
//! See the crate README and RE-001 provider proof for native premises and
//! limits, especially the distinction between non-admission and native return.

extern crate alloc;

use alloc::vec::Vec;

/// Chosen source value, with consumption relative to the supplied slice.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    pub values: Vec<u64>,
    pub consumed: usize,
}

/// Source observations and host outcomes, not recovered native enum tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Logical non-admission; does not imply normal native error return.
    NotAdmitted,
    /// Reaching the observed mode-zero/depth-zero failure call after '['.
    DepthZero,
    /// The mode-zero/depth-one ordinary rejection after '['.
    DepthOne,
    /// A complete canonical list fails the credited strict ordering relation.
    OrderingInvariant,
    /// The next initialized length exceeds the native normal domain or host bound.
    HostCapacity,
    /// Actual fallible source reservation failed; not a native OOM observation.
    HostAllocation,
}

const NATIVE_MAX_WORDS: u128 = 1_u128 << 59;

// Parameterizing only the byte bound permits arithmetic checks without enormous
// allocations or pretending that the host has another pointer width.
fn length_fits(required_words: u128, host_max_bytes: u128) -> bool {
    required_words <= NATIVE_MAX_WORDS
        && required_words
            .checked_mul(core::mem::size_of::<u64>() as u128)
            .is_some_and(|bytes| bytes <= host_max_bytes)
}

fn append(values: &mut Vec<u64>, value: u64) -> Result<(), Failure> {
    let required = values.len().checked_add(1).ok_or(Failure::HostCapacity)?;
    if !length_fits(required as u128, isize::MAX as u128) {
        return Err(Failure::HostCapacity);
    }
    // All reservation failures are own-host resource outcomes. Source spare
    // capacity and growth need not reproduce the native allocator's capacity.
    values.try_reserve(1).map_err(|_| Failure::HostAllocation)?;
    values.push(value);
    Ok(())
}

fn skip_whitespace(input: &[u8], cursor: &mut usize) {
    while matches!(input.get(*cursor), Some(b'\t' | b'\n' | b'\r' | b' ')) {
        *cursor += 1;
    }
}

fn integer(input: &[u8], cursor: &mut usize) -> Result<u64, Failure> {
    match input.get(*cursor) {
        Some(b'0') => {
            *cursor += 1;
            Ok(0)
        }
        Some(b'1'..=b'9') => {
            let mut value = 0_u64;
            while let Some(&digit @ b'0'..=b'9') = input.get(*cursor) {
                value = value
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(digit - b'0')))
                    .ok_or(Failure::NotAdmitted)?;
                *cursor += 1;
            }
            Ok(value)
        }
        _ => Err(Failure::NotAdmitted),
    }
}

fn ordered(values: &[u64]) -> bool {
    // SAFETY: exactly N initialized u64s are supplied with capacity=count=N
    // and head=0. A valid slice is within isize::MAX bytes. The empty slice
    // satisfies the zero-capacity case; no native spare capacity is passed.
    unsafe {
        node115_nonce_ring::node115_nonce_ring_is_ordered(
            values.as_ptr(),
            values.len(),
            0,
            values.len(),
        )
    }
}

/// Decode the selected prefix, then apply the existing strict ordering check.
///
/// `input` begins at the selected native entry cursor; mode and depth are raw
/// bytes. Mode zero checks depth only after recognizing an opening bracket.
/// Nonzero mode bypasses depth. Only success exposes consumption and values through this entry point.
/// Correspondence requires the provider proof's native preservation/ordinary-
/// flow premises and successful own-host capacity admission and reservation.
pub fn decode_nonce_text(input: &[u8], mode: u8, depth: u8) -> Result<Parsed, Failure> {
    decode_nonce_text_detailed(input, mode, depth).map_err(|e| e.failure)
}

/// Sequence error operands from #115, relative to the supplied input.
/// Codes are the first words passed to the error helper, before decoration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceError {
    pub code: u8,
    /// Cursor when the sequence reader reports the error.
    pub cursor: usize,
    /// Exclusive prefix end supplied to position_of_index.
    pub peek_end: usize,
    /// Cursor after the provider's closing check.
    pub after_close: usize,
    /// Secondary error discarded by the provider, if the close also failed.
    pub discarded_code: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError {
    pub failure: Failure,
    pub sequence: Option<SequenceError>,
}

impl From<Failure> for DecodeError {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            sequence: None,
        }
    }
}

fn sequence_error(input: &[u8], cursor: usize, code: u8) -> DecodeError {
    // has_next has already skipped whitespace. On its error paths the
    // closing check can see only EOF, a non-comma mismatch, or a trailing ']'.
    let (after_close, discarded_code) = match input.get(cursor) {
        None => (cursor, Some(2)),
        Some(b']') => (cursor + 1, None),
        Some(_) => (cursor, Some(0x16)),
    };
    DecodeError {
        failure: Failure::NotAdmitted,
        sequence: Some(SequenceError {
            code,
            cursor,
            peek_end: (cursor + 1).min(input.len()),
            after_close,
            discarded_code,
        }),
    }
}

/// As [`decode_nonce_text`], with diagnostics for failures from the sequence
/// helper at 0x1dbe700. Assumes ordinary, cursor-preserving error construction.
/// Opening, element (including numeric suffix), ordering and host failures
/// have no sequence diagnostic. Positions are byte offsets, not line numbers.
pub fn decode_nonce_text_detailed(
    input: &[u8],
    mode: u8,
    depth: u8,
) -> Result<Parsed, DecodeError> {
    let mut cursor = 0;
    skip_whitespace(input, &mut cursor);
    if input.get(cursor) != Some(&b'[') {
        return Err(Failure::NotAdmitted.into());
    }
    cursor += 1;
    if mode == 0 {
        match depth {
            0 => return Err(Failure::DepthZero.into()),
            1 => return Err(Failure::DepthOne.into()),
            _ => {}
        }
    }

    let mut values = Vec::new();
    loop {
        skip_whitespace(input, &mut cursor);
        match input.get(cursor) {
            None => return Err(sequence_error(input, cursor, 2)),
            Some(b']') => {
                cursor += 1;
                break;
            }
            _ if values.is_empty() => {}
            Some(b',') => {
                cursor += 1;
                skip_whitespace(input, &mut cursor);
                match input.get(cursor) {
                    None => return Err(sequence_error(input, cursor, 5)),
                    Some(b']') => return Err(sequence_error(input, cursor, 0x15)),
                    _ => {}
                }
            }
            _ => return Err(sequence_error(input, cursor, 7)),
        }
        let value = integer(input, &mut cursor)?;
        append(&mut values, value)?;
        // These bytes belong to the number reader, before has_next runs.
        if matches!(input.get(cursor), Some(b'.' | b'e' | b'E' | b'0'..=b'9')) {
            return Err(Failure::NotAdmitted.into());
        }
    }

    // In particular, malformed [2,1,] must not become OrderingInvariant.
    if !ordered(&values) {
        return Err(Failure::OrderingInvariant.into());
    }
    Ok(Parsed {
        values,
        consumed: cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::length_fits;

    #[test]
    fn pre_source_resource_arithmetic() {
        // Mechanical projection of the independently frozen resource JSON.
        // This tests arithmetic only, not a physical allocator or native OOM.
        let rows = include_str!("../tests/resource-arithmetic.tsv");
        let mut count = 0;
        for row in rows.lines().skip(1) {
            let fields: alloc::vec::Vec<_> = row.split('\t').collect();
            assert_eq!(fields.len(), 3);
            let words: u128 = fields[0].parse().unwrap();
            let max_bytes: u128 = fields[1].parse().unwrap();
            let expected: bool = fields[2].parse().unwrap();
            assert_eq!(length_fits(words, max_bytes), expected, "{row}");
            count += 1;
        }
        assert_eq!(count, 55);
    }
}
