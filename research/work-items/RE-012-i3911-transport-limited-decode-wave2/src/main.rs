//! RE-012 #3911: `net_utils::tcp::typed` limited decode wrappers (Wave 2).
//!
//! Clean-room reconstruction of three first-party `transport` limited-decode
//! wrappers in Linux x86-64 node #115 (`a6e2897c...`):
//! - `0x26fe940..0x26ff205` (2,245 B): 160 B 6-variant Drop enum (`Err` niche `0x80000000_00000005`)
//! - `0x26ff210..0x26ff830` (1,568 B): 48 B 5-variant Drop enum (`Err` niche `5`)
//! - `0x27005e0..0x2700cb6` (1,750 B): 400 B 8-variant Drop enum (`Err` niche `0x80000000_00000007`)
#![forbid(unsafe_code)]

use bincode_fork::DecodeError;
use std::hint::black_box;
use std::time::Instant;

#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}

pub struct SliceReader<'a> {
    pub slice: &'a [u8],
}

pub struct DecoderImpl<'a> {
    pub reader: SliceReader<'a>,
    pub config: Configuration,
    pub bytes_read: usize,
}

pub trait Decode: Sized {
    fn decode(decoder: &mut DecoderImpl<'_>) -> Result<Self, DecodeError>;
}

pub struct UnwindDrop(pub u64);

impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self as *mut UnwindDrop);
        if black_box(false) {
            panic!("unwind drop");
        }
    }
}

/// 48-byte 5-variant Drop enum (`Result<D1568, DecodeError>` uses tag `5` for `Err`).
#[allow(dead_code)]
pub enum D1568 {
    V0([u64; 5]),
    V1([u64; 5]),
    V2([u64; 5]),
    V3([u64; 5]),
    V4([u64; 5]),
}

impl Drop for D1568 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("drop d1568");
        }
    }
}

/// 400-byte 8-variant Drop enum (`Vec<u8>` at +0x00 yields `Err` niche `0x80000000_00000007`).
#[allow(dead_code)]
pub enum D1750 {
    V0(Vec<u8>, UnwindDrop, [u64; 46]),
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
}

/// 160-byte 6-variant Drop enum (`Vec<u8>` at +0x00 yields `Err` niche `0x80000000_00000005`).
#[allow(dead_code)]
pub enum D2245 {
    V0(Vec<u8>, UnwindDrop, [u64; 16]),
    V1,
    V2,
    V3,
    V4,
    V5,
}

impl Decode for D1568 {
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        black_box(decoder as *mut _);
        if black_box(false) {
            panic!("decode d1568");
        }
        if black_box(false) {
            return Err(DecodeError::UnexpectedEnd { additional: 1 });
        }
        Ok(D1568::V0([0; 5]))
    }
}

impl Decode for D1750 {
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        black_box(decoder as *mut _);
        if black_box(false) {
            panic!("decode d1750");
        }
        if black_box(false) {
            return Err(DecodeError::UnexpectedEnd { additional: 1 });
        }
        Ok(D1750::V0(Vec::new(), UnwindDrop(0), [0; 46]))
    }
}

impl Decode for D2245 {
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        black_box(decoder as *mut _);
        if black_box(false) {
            panic!("decode d2245");
        }
        if black_box(false) {
            return Err(DecodeError::UnexpectedEnd { additional: 1 });
        }
        Ok(D2245::V0(Vec::new(), UnwindDrop(0), [0; 16]))
    }
}

#[inline(never)]
fn decode_value<D: Decode>(decoder: &mut DecoderImpl<'_>) -> Result<D, DecodeError> {
    D::decode(decoder)
}

fn decode_from_slice<D: Decode>(
    src: &[u8],
    config: Configuration,
) -> Result<(D, usize), DecodeError> {
    let mut decoder = DecoderImpl {
        reader: SliceReader { slice: src },
        config,
        bytes_read: 0,
    };
    let value = decode_value(&mut decoder)?;
    let bytes_read = src.len() - decoder.reader.slice.len();
    Ok((value, bytes_read))
}

fn with_bytes_read<D>(
    result: Result<(D, usize), DecodeError>,
) -> (Result<D, DecodeError>, Option<usize>) {
    match result {
        Ok((value, n)) => (Ok(value), Some(n)),
        Err(error) => (Err(error), None),
    }
}

#[allow(clippy::redundant_closure)]
fn maybe_block_in_place<R>(f: impl FnOnce() -> R, blocking: bool) -> R {
    if blocking {
        tokio::task::block_in_place(|| f())
    } else {
        f()
    }
}

#[inline(never)]
fn limited_decode<D: Decode>(
    bytes: &[u8],
    limit: usize,
    blocking: bool,
    _description: &str,
) -> Result<D, DecodeError> {
    let start = Instant::now();
    let config = Configuration { limit: Some(limit) };
    let (value, _bytes_read) = maybe_block_in_place(
        || with_bytes_read(decode_from_slice::<D>(bytes, config)),
        blocking,
    );
    let _elapsed = start.elapsed();
    if blocking {
        let _ = node115_base::build_mode::cached_arguments();
    }
    value
}

/// Second call site for `tokio::task::block_in_place` so Tokio's `Reset::drop`
/// unwind guard is shared out-of-line rather than single-caller inlined.
#[inline(never)]
fn extra_bip() {
    tokio::task::block_in_place(|| {
        black_box(());
    });
}

fn main() {
    black_box(extra_bip as fn());
    #[cfg(feature = "s1568")]
    black_box(limited_decode::<D1568> as *const ());
    #[cfg(feature = "s1750")]
    black_box(limited_decode::<D1750> as *const ());
    #[cfg(feature = "s2245")]
    black_box(limited_decode::<D2245> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn payload_and_result_layouts_match_node115() {
        assert_eq!(size_of::<D1568>(), 48);
        assert_eq!(align_of::<D1568>(), 8);
        assert_eq!(size_of::<Result<D1568, DecodeError>>(), 48);

        assert_eq!(size_of::<D1750>(), 400);
        assert_eq!(align_of::<D1750>(), 8);
        assert_eq!(size_of::<Result<D1750, DecodeError>>(), 400);

        assert_eq!(size_of::<D2245>(), 160);
        assert_eq!(align_of::<D2245>(), 8);
        assert_eq!(size_of::<Result<D2245, DecodeError>>(), 160);
    }

    #[test]
    fn direct_and_blocking_decode_succeed_without_runtime() {
        assert!(limited_decode::<D1568>(b"abc", 64, false, "d1568").is_ok());
        assert!(limited_decode::<D1750>(b"abc", 64, false, "d1750").is_ok());
        assert!(limited_decode::<D2245>(b"abc", 64, false, "d2245").is_ok());
    }

    #[test]
    fn blocking_decode_runs_under_multi_thread_runtime() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("multi-thread runtime");
        rt.block_on(async {
            assert!(limited_decode::<D1568>(b"xyz", 128, true, "d1568").is_ok());
            assert!(limited_decode::<D1750>(b"xyz", 128, true, "d1750").is_ok());
            assert!(limited_decode::<D2245>(b"xyz", 128, true, "d2245").is_ok());
        });
    }
}
