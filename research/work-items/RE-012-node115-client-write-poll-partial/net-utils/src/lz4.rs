//! Size-prefixed LZ4 block compressor and decompressor composed from the verified
//! node #115 LZ4 micro-crates (`dictionary-kernel`, `match-extension`,
//! `match-sequence`, `literal-encoder`, and `lz4-decode`).

use node115_lz4_decode::{self as decoder, DecodeError};
use node115_lz4_dictionary_kernel::{
    BeforeProbe, Probe, Verdict, large_bucket, large_probe, small_bucket, small_probe,
};
use node115_lz4_literal_encoder as literal_encoder;
use node115_lz4_match_extension as match_extension;
use node115_lz4_match_sequence as match_sequence;
use node115_tcp_compression_plan::{Codec, Plan, plan as compression_plan};

/// Errors produced during LZ4 compression or decompression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lz4Error {
    InputTooLarge,
    SinkOverflow,
    Decode(DecodeError),
}

impl core::fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "lz4 input exceeds u32 length"),
            Self::SinkOverflow => write!(f, "lz4 compression sink overflow"),
            Self::Decode(e) => write!(f, "decompress_lz4 failure: {e:?}"),
        }
    }
}

impl std::error::Error for Lz4Error {}

/// TCP encoder allocation including the four-byte LE prefix. The checked
/// product precedes integer division at 0x5ab5c58..0x5ab5c81.
pub fn max_compressed_len(input_len: usize) -> Option<usize> {
    Some(input_len.checked_mul(110)? / 100 + 24)
}

/// Compress `input` into a 4-byte little-endian uncompressed-length prefix followed
/// by an LZ4 block, using the exact node #115 dictionary/extension/sequence/literal
/// micro-crates (`SmallTable` for `input.len() < 65535`, `LargeTable` otherwise).
#[inline]
pub fn compress_prepend_size(input: &[u8]) -> Result<Vec<u8>, Lz4Error> {
    let raw_len = u32::try_from(input.len()).map_err(|_| Lz4Error::InputTooLarge)?;
    let cap = max_compressed_len(input.len()).ok_or(Lz4Error::InputTooLarge)?;
    let mut out = vec![0u8; cap];
    out[..4].copy_from_slice(&raw_len.to_le_bytes());

    // 0x5ab5c9f..0x5ab5cba initializes the sink after the prefix.
    let mut sink = BlockSink {
        bytes: &mut out[4..],
        used: 0,
    };
    // The writer allocates the zeroed dictionary before entering either
    // compressor, including when a short block has only literals.
    if input.len() < 65_535 {
        compress_block(
            input,
            &mut sink,
            &mut dictionary::<u16>(),
            small_probe,
            |bytes| small_bucket(bytes[..4].try_into().unwrap()),
        )?;
    } else {
        compress_block(
            input,
            &mut sink,
            &mut dictionary::<u32>(),
            large_probe,
            |bytes| large_bucket(bytes[..8].try_into().unwrap()),
        )?;
    }

    let used = sink.used;
    out.truncate(4 + used);
    Ok(out)
}

// Both calls (0x5ab5d26 and 0x5ab5e3f) receive a pointer to a
// dictionary owner and a separate {data, capacity, cursor} record.
fn dictionary<T: Default + Clone>() -> Box<[T; 4096]> {
    vec![T::default(); 4096]
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

#[repr(C)]
struct BlockSink<'a> {
    bytes: &'a mut [u8],
    used: usize,
}

#[inline(never)]
fn compress_block<T: TryFrom<usize>>(
    input: &[u8],
    output: &mut BlockSink<'_>,
    table: &mut Box<[T; 4096]>,
    probe: impl Fn(&mut [T; 4096], &[u8], usize, u64) -> Result<Probe, BeforeProbe>,
    bucket: impl Fn(&[u8]) -> usize,
) -> Result<(), Lz4Error> {
    let BlockSink { bytes: sink, used } = output;
    if input.len() <= 12 {
        return literal_encoder::encode(input, 0, input.len(), sink, used)
            .map_err(|_| Lz4Error::SinkOverflow);
    }
    let limit = input.len() - 12;
    let mut anchor = 0;
    // The native first seed stores offset zero into an already zeroed table.
    let mut pos = 1;
    let mut step = 32;
    while pos <= limit {
        let entry = probe(table, input, pos, 0).map_err(|_| Lz4Error::SinkOverflow)?;
        let (mut candidate, distance) = match entry.verdict {
            Verdict::Match {
                candidate,
                distance,
            } if distance != 0 => (candidate, distance),
            _ => {
                pos += step >> 5;
                step += 1;
                continue;
            }
        };
        while pos > anchor && candidate > 0 && input[pos - 1] == input[candidate - 1] {
            pos -= 1;
            candidate -= 1;
        }
        let mut end = pos + 4;
        let extra = match_extension::extend(input, input, &mut end, candidate + 4)
            .map_err(|_| Lz4Error::SinkOverflow)?;
        // The extension stops at len - 6, leaving an eight-byte hash load at end - 2.
        let seed = end - 2;
        table[bucket(&input[seed..])] = T::try_from(seed).map_err(|_| Lz4Error::InputTooLarge)?;
        match_sequence::emit(
            &input[anchor..pos],
            extra as u64,
            distance as u16,
            sink,
            used,
        )
        .map_err(|_| Lz4Error::SinkOverflow)?;
        anchor = end;
        pos = end;
        step = 32;
    }
    literal_encoder::encode(input, anchor, input.len(), sink, used)
        .map_err(|_| Lz4Error::SinkOverflow)
}

/// Decompress a size-prefixed LZ4 block enforcing `max_output_bytes`.
pub fn decompress_size_prepended(input: &[u8], max_output_bytes: u64) -> Result<Vec<u8>, Lz4Error> {
    decoder::decode(input, max_output_bytes).map_err(Lz4Error::Decode)
}

/// Decide whether `input_len` on `port` should be LZ4-compressed according to
/// node #115 `node115-tcp-compression-plan` (`input_len < 1025` or port `3998`/`3999` => raw).
pub fn should_compress_for_port(input_len: usize, port: u16) -> Option<Codec> {
    match compression_plan(input_len as u64, u32::from(port)) {
        Ok(Plan::Compress(cp)) => Some(cp.codec()),
        _ => None,
    }
}
