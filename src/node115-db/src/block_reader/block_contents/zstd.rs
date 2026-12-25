//! Zstandard streams with raw or trained dictionaries from RocksDB tags 7 and 64.
//! See RFC 8878 sections 3–4 for modern frames and RE-009-i3910-legacy44 for v01–v07. #115 uses one-shot decoding.
mod fse;
mod legacy;
mod literals;
mod sequences;

use super::ContentsError::{self, Allocation, InvalidZstd, OutputLimit};
use node115_block_handle_codec::decode_varint64;
use twox_hash::XxHash64;

type Result<T> = std::result::Result<T, ContentsError>;

/// The table must be known to have no compression dictionary. A zero frame
/// dictionary ID alone cannot establish this: a hidden dictionary may
/// change the initial repeat distances without changing the frame bytes.
pub(super) fn decode(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    decode_with_dictionary(data, limit, &[])
}

/// Supply the dictionary bytes selected by this SST's metadata. An empty
/// slice means no dictionary. Raw bytes are borrowed as preceding history
/// and are never charged against the output capacity.
pub(super) fn decode_with_dictionary(
    data: &[u8],
    limit: usize,
    dictionary: &[u8],
) -> Result<Vec<u8>> {
    // Every supported table version has this RocksDB prefix. It describes
    // total destination capacity, separately from each frame's content size.
    let (n, used) = decode_varint64(&data[..data.len().min(5)], 0).ok_or(InvalidZstd)?;
    let capacity = n as u32 as usize;
    if capacity > limit {
        return Err(OutputLimit {
            size: capacity,
            limit,
        });
    }
    let mut input = &data[used..];
    let mut output = Vec::new();
    while !input.is_empty() {
        match number(&mut input, 4)? {
            0xfd2f_b528 => frame(&mut input, &mut output, capacity, dictionary)?,
            magic @ (0x1eb5_2ffd | 0xfd2f_b522..=0xfd2f_b527) => {
                legacy::frame(magic, &mut input, &mut output, capacity, dictionary)?
            }
            0x184d_2a50..=0x184d_2a5f => {
                let len = number(&mut input, 4)?;
                take(&mut input, len)?;
            }
            _ => return Err(InvalidZstd),
        }
    }
    Ok(output)
}

fn frame(
    input: &mut &[u8],
    output: &mut Vec<u8>,
    capacity: usize,
    dictionary: &[u8],
) -> Result<()> {
    // Reinitialize from the original dictionary at every frame boundary.
    // A shorter slice, even one beginning with the magic, is pure content.
    let mut literal_state = literals::Literals::default();
    let (id, mut history) =
        if dictionary.len() >= 8 && dictionary.starts_with(&0xec30_a437u32.to_le_bytes()) {
            let mut header = &dictionary[4..];
            let id = number(&mut header, 4)?;
            literal_state.load_tree(&mut header)?;
            (id, sequences::History::trained(header)?)
        } else {
            (0, sequences::History::with_dictionary(dictionary))
        };
    let flags = byte(input)?;
    if flags & 8 != 0 {
        return Err(InvalidZstd);
    }
    let single = flags & 32 != 0;
    let window = if single {
        None
    } else {
        let descriptor = byte(input)?;
        let log = 10 + (descriptor >> 3);
        if log > 31 {
            return Err(InvalidZstd);
        }
        let base = 1usize << log;
        Some(base + (base >> 3) * usize::from(descriptor & 7))
    };
    let dict_size = [0, 1, 2, 4][usize::from(flags & 3)];
    let requested = number(input, dict_size)?;
    if requested != 0 && requested != id {
        return Err(InvalidZstd);
    }
    let width = [usize::from(single), 2, 4, 8][usize::from(flags >> 6)];
    let size_field = match width {
        0 => None,
        2 => Some(number(input, 2)? + 256),
        _ => Some(number(input, width)?),
    };
    // The single-segment window still uses the raw value, even when the
    // 64-bit all-ones sentinel suppresses the final content-size check.
    let declared = size_field.filter(|&size| size as u64 != u64::MAX);
    let start = output.len();
    let end = if let Some(size) = declared {
        start
            .checked_add(size)
            .filter(|&n| n <= capacity)
            .ok_or(InvalidZstd)?
    } else {
        capacity
    };
    let block_max = window.or(size_field).ok_or(InvalidZstd)?.min(128 * 1024);
    loop {
        let header = number(input, 3)?;
        let count = header >> 3;
        // The 1.5.6 one-shot path checks raw and RLE blocks against the
        // destination. The compressed path bounds its input and literals
        // separately by the frame's block maximum.
        match (header >> 1) & 3 {
            0 => {
                let bytes = take(input, count)?;
                room(output, count, end)?;
                output.extend_from_slice(bytes);
            }
            1 => {
                let value = byte(input)?;
                let size = room(output, count, end)?;
                output.resize(size, value);
            }
            2 if count <= block_max => {
                let mut payload = take(input, count)?;
                let raw = payload.first().ok_or(InvalidZstd)? & 3 == 0;
                let available = (end - output.len()).min(block_max);
                let literals = literal_state.read(&mut payload, available)?;
                // Model the native limit when literals would be placed
                // after the block in a large destination. The Rust buffer
                // remains separate. Raw literals with 32 trailing bytes
                // can be referenced directly, so that limit doesn't apply.
                let direct = raw && payload.len() >= 32;
                let staged = !direct && capacity - output.len() > block_max + literals.len() + 64;
                let bound = if staged {
                    end.min(output.len().saturating_add(block_max + 32))
                } else {
                    end
                };
                history.expand(payload, literals, output, start, bound)?;
            }
            _ => return Err(InvalidZstd),
        }
        if header & 1 != 0 {
            break;
        }
    }
    if declared.is_some() && output.len() != end {
        return Err(InvalidZstd);
    }
    if flags & 4 != 0 && XxHash64::oneshot(0, &output[start..]) as u32 != number(input, 4)? as u32 {
        return Err(InvalidZstd);
    }
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (value, rest) = input.split_at_checked(len).ok_or(InvalidZstd)?;
    *input = rest;
    Ok(value)
}

fn byte(input: &mut &[u8]) -> Result<u8> {
    input.split_off_first().copied().ok_or(InvalidZstd)
}

fn number(input: &mut &[u8], len: usize) -> Result<usize> {
    let mut bytes = [0; 8];
    bytes[..len].copy_from_slice(take(input, len)?);
    usize::try_from(u64::from_le_bytes(bytes)).map_err(|_| InvalidZstd)
}

// Check the entire append, then grow only when actual decoded data needs it.
fn room(buf: &mut Vec<u8>, add: usize, bound: usize) -> Result<usize> {
    let size = buf
        .len()
        .checked_add(add)
        .filter(|&n| n <= bound)
        .ok_or(InvalidZstd)?;
    if size > buf.capacity() {
        let next = buf.len().saturating_mul(2).max(256).max(size).min(bound);
        buf.try_reserve_exact(next - buf.len())
            .map_err(|_| Allocation)?;
    }
    Ok(size)
}

// Data sections are at most a single block. The highest set bit in the
// last byte marks the end; codes are consumed in descending bit order.
struct Reverse<'a> {
    data: &'a [u8],
    left: usize,
}

impl<'a> Reverse<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let high = data
            .last()
            .and_then(|x| x.checked_ilog2())
            .ok_or(InvalidZstd)?;
        Ok(Self {
            data,
            left: (data.len() - 1) * 8 + high as usize,
        })
    }

    fn prefix(&self, width: u8) -> usize {
        let n = usize::from(width);
        let available = n.min(self.left);
        let start = self.left - available;
        let bytes = &self.data[start >> 3..];
        let mut word = [0; 8];
        let count = bytes.len().min(word.len());
        word[..count].copy_from_slice(&bytes[..count]);
        let bits = u64::from_le_bytes(word) >> (start & 7);
        ((bits as usize) & ((1usize << available) - 1)) << (n - available)
    }

    fn read(&mut self, width: u8) -> Result<usize> {
        let value = self.prefix(width);
        self.advance(width)?;
        Ok(value)
    }

    fn advance(&mut self, width: u8) -> Result<()> {
        self.left = self
            .left
            .checked_sub(usize::from(width))
            .ok_or(InvalidZstd)?;
        Ok(())
    }

    fn finish(self) -> Result<()> {
        if self.left == 0 {
            Ok(())
        } else {
            Err(InvalidZstd)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd, 0x20, 0, 1, 0, 0];
    const SKIP: &[u8] = &[0x5f, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 7, 8, 9];
    const ABC: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0x24, 3, 0x19, 0, 0, b'a', b'b', b'c', 0x99, 0x09, 0x77, 0xad,
    ];

    #[test]
    fn capacity_precedes_content_and_only_actual_output_is_reserved() {
        let mut input = vec![0xff, 0xff, 0xff, 0xff, 0x0f];
        input.extend_from_slice(SKIP);
        assert_eq!(
            decode(&input, 4),
            Err(OutputLimit {
                size: u32::MAX as usize,
                limit: 4
            })
        );
        assert_eq!(decode(&input, u32::MAX as usize).unwrap().capacity(), 0);
        assert_eq!(decode(&[0], 0).unwrap(), b"");
        assert_eq!(decode(&[0x80; 5], usize::MAX), Err(InvalidZstd));
    }

    #[test]
    fn checksum_and_size_are_per_frame_and_capacity_is_shared() {
        let mut input = [&[8][..], ABC, EMPTY, SKIP, ABC].concat();
        assert_eq!(decode(&input, 8).unwrap(), b"abcabc");
        input[0] = 5;
        assert_eq!(decode(&input, 8), Err(InvalidZstd));
        input[0] = 8;
        *input.last_mut().unwrap() ^= 1;
        assert_eq!(decode(&input, 8), Err(InvalidZstd));
        input.pop();
        assert_eq!(decode(&input, 8), Err(InvalidZstd));
    }

    #[test]
    fn no_history_before_the_current_frame() {
        let mut input = [
            &[6][..],
            ABC,
            &[
                0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x3d, 0, 0, 0, 1, 0x54, 0, 2, 0, 4,
            ],
        ]
        .concat();
        // The second frame requests distance 1 before writing anything.
        assert_eq!(decode(&input, 6), Err(InvalidZstd));
        let mut with_id = vec![3, 0x28, 0xb5, 0x2f, 0xfd, 0x21, 1, 3, 0x1b, 0, 0, 9];
        assert_eq!(decode(&with_id, 3), Err(InvalidZstd));
        with_id[6] = 0;
        assert_eq!(decode(&with_id, 3).unwrap(), [9; 3]);
        input.truncate(1 + ABC.len());
        input.push(1);
        assert_eq!(decode(&input, 6), Err(InvalidZstd));
    }

    #[test]
    fn zero_id_assumes_the_standard_initial_distances() {
        let frame = [
            6, 0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x55, 0, 0, 0x18, b'X', b'Y', b'Z', 1, 0x54, 3, 0, 0,
            1,
        ];
        assert_eq!(decode(&frame, 6).unwrap(), b"XYZZZZ");
    }
}

#[cfg(test)]
mod dictionary_tests {
    use super::*;

    // LL=0, explicit distance 1, length 3, RLE sequence tables.
    const MATCH: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x3d, 0, 0, 0, 1, 0x54, 0, 2, 0, 4,
    ];

    #[test]
    fn short_history_repeats_across_the_dictionary_boundary() {
        let bytes = [&[3][..], MATCH].concat();
        assert_eq!(decode(&bytes, 3), Err(InvalidZstd));
        assert_eq!(decode_with_dictionary(&bytes, 3, b"x").unwrap(), b"xxx");
        assert_eq!(
            decode_with_dictionary(&bytes, 2, b"x"),
            Err(OutputLimit { size: 3, limit: 2 })
        );
    }

    #[test]
    fn dictionary_restarts_after_each_frame() {
        let raw = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 1, 9, 0, 0, b'a'];
        let bytes = [&[7][..], MATCH, &raw, MATCH].concat();
        assert_eq!(
            decode_with_dictionary(&bytes, 7, b"xyz").unwrap(),
            b"zzzazzz"
        );
    }

    #[test]
    fn distinguish_full_dictionary_header_from_short_raw_bytes() {
        let input = [&[3][..], MATCH].concat();
        let header = [0x37, 0xa4, 0x30, 0xec, 1, 2, 3, 4];
        assert_eq!(
            decode_with_dictionary(&input, 3, &header[..7]).unwrap(),
            [3; 3]
        );
        assert_eq!(decode_with_dictionary(&input, 3, &header), Err(InvalidZstd));
    }
}
