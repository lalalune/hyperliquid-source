
//! Copied from RE-012-i3911-net-utils-maybe-block-in-place-wave3/lib.rs. Clean-room node #115 reconstruction of four previously uncovered
//! `net_utils/src/tcp/typed.rs` inlined-`DecoderImpl` `maybe_block_in_place`
//! FDEs (+5,411 B):
//!   - `0x4e465a0` (1,447 B): 48-byte 5-variant Drop enum (`Err` niche `5`)
//!   - `0x4e48760` (1,364 B): 24-byte `Vec`-backed Drop payload (`Ok` tag `0x12`)
//!   - `0x4e49490` (1,232 B): 16-byte align-8 Drop payload (`Ok` tag `0x12`)
//!   - `0x4e4a1e0` (1,368 B): 24-byte `Copy` enum payload (`Ok` tag `0x12`, no Drop)

use std::hint::black_box;
use std::str::Utf8Error;
use std::time::Duration;
use tokio::task::block_in_place;

#[inline(never)]
pub fn maybe_block_in_place<T, W: FnOnce() -> T>(work: W, blocking: bool) -> T {
    if blocking {
        block_in_place(move || work())
    } else {
        work()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
pub enum IntegerType {
    U8 = 0,
    U16 = 1,
    U32 = 2,
    U64 = 3,
    U128 = 4,
    Usize = 5,
    I8 = 6,
    I16 = 7,
    I32 = 8,
    I64 = 9,
    I128 = 10,
    Isize = 11,
    Reserved = 12,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum AllowedEnumVariants {
    Range { min: u32, max: u32 },
    Allowed(&'static [u32]),
}

/// Complete 18-variant `bincode_fork::error::DecodeError` layout (32 B, align 8,
/// discriminants `0..=17`, placing `Result<T, DecodeError>::Ok` at tag `0x12`
/// when `T` is `<= 24` bytes without a covering niche).
#[derive(Debug)]
#[allow(dead_code)]
pub enum DecodeError {
    UnexpectedEnd { additional: usize },
    InvalidBytesLength,
    LimitExceeded,
    InvalidIntegerType {
        expected: IntegerType,
        found: IntegerType,
    },
    NonZeroTypeIsZero { non_zero_type: IntegerType },
    UnexpectedVariant {
        type_name: &'static str,
        allowed: &'static AllowedEnumVariants,
        found: u32,
    },
    Utf8 { inner: Utf8Error },
    InvalidCharEncoding([u8; 4]),
    InvalidBooleanValue(u8),
    ArrayLengthMismatch { required: usize, found: usize },
    OutsideUsizeRange(u64),
    EmptyEnum { type_name: &'static str },
    InvalidDuration { secs: u64, nanos: u32 },
    InvalidSystemTime { duration: Duration },
    CStringNulError { position: usize },
    Io {
        inner: std::io::Error,
        additional: usize,
    },
    Other(&'static str),
    OtherString(String),
}

pub struct SliceReader<'de> {
    pub slice: &'de [u8],
}

#[derive(Clone, Copy)]
pub struct Config {
    pub limit: Option<usize>,
}

pub struct DecoderImpl<'de> {
    pub reader: SliceReader<'de>,
    pub config: Config,
    pub bytes_read: usize,
}

pub trait Decode: Sized {
    fn decode(dec: &mut DecoderImpl<'_>) -> Result<Self, DecodeError>;
}

/// Clean-room equivalent of `z_forks/bincode-fork/src/lib.rs:171:22`
/// (`slice.len() - decoder.reader.slice.len()` under `overflow-checks = true`).
pub fn decode_from_slice<D: Decode>(
    slice: &[u8],
    config: Config,
) -> Result<(D, usize), DecodeError> {
    let reader = SliceReader { slice };
    let mut dec = DecoderImpl {
        reader,
        config,
        bytes_read: 0,
    };
    let val = D::decode(&mut dec)?;
    let bytes_read = slice.len() - dec.reader.slice.len();
    Ok((val, bytes_read))
}

#[cfg(any(test, shape_1232, not(any(shape_1364, shape_1368, shape_1447))))]
pub struct T16Drop(pub [u64; 2]);

#[cfg(any(test, shape_1232, not(any(shape_1364, shape_1368, shape_1447))))]
impl Drop for T16Drop {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("drop t16");
        }
    }
}

#[cfg(any(test, shape_1232, not(any(shape_1364, shape_1368, shape_1447))))]
impl Decode for T16Drop {
    #[inline(never)]
    fn decode(dec: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        if black_box(false) {
            panic!("{:?}", dec.reader.slice);
        }
        if black_box(false) {
            return Err(DecodeError::InvalidBytesLength);
        }
        Ok(T16Drop([0; 2]))
    }
}

#[cfg(any(test, shape_1364, not(any(shape_1232, shape_1368, shape_1447))))]
pub struct T24Drop(pub Vec<u8>);

#[cfg(any(test, shape_1364, not(any(shape_1232, shape_1368, shape_1447))))]
impl Drop for T24Drop {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("drop t24");
        }
    }
}

#[cfg(any(test, shape_1364, not(any(shape_1232, shape_1368, shape_1447))))]
impl Decode for T24Drop {
    #[inline(never)]
    fn decode(dec: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        if black_box(false) {
            panic!("{:?}", dec.reader.slice);
        }
        if black_box(false) {
            return Err(DecodeError::InvalidBytesLength);
        }
        Ok(T24Drop(Vec::new()))
    }
}

#[cfg(any(test, shape_1368, not(any(shape_1232, shape_1364, shape_1447))))]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum T24Copy {
    A(u8, u64, u64),
    B(u32, u64, u64),
}

#[cfg(any(test, shape_1368, not(any(shape_1232, shape_1364, shape_1447))))]
impl Decode for T24Copy {
    #[inline(never)]
    fn decode(dec: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        if black_box(false) {
            panic!("{:?}", dec.reader.slice);
        }
        if black_box(false) {
            return Err(DecodeError::InvalidBytesLength);
        }
        Ok(T24Copy::A(0, 0, 0))
    }
}

#[cfg(any(test, shape_1447, not(any(shape_1232, shape_1364, shape_1368))))]
#[allow(dead_code)]
pub enum Enum5Drop {
    V0([u64; 5]),
    V1([u64; 5]),
    V2([u64; 5]),
    V3([u64; 5]),
    V4([u64; 5]),
}

#[cfg(any(test, shape_1447, not(any(shape_1232, shape_1364, shape_1368))))]
impl Drop for Enum5Drop {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("drop enum5");
        }
    }
}

#[cfg(any(test, shape_1447, not(any(shape_1232, shape_1364, shape_1368))))]
impl Decode for Enum5Drop {
    #[inline(never)]
    fn decode(dec: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
        if black_box(false) {
            panic!("{:?}", dec.reader.slice);
        }
        if black_box(false) {
            return Err(DecodeError::InvalidBytesLength);
        }
        Ok(Enum5Drop::V0([0; 5]))
    }
}

#[cfg(any(test, shape_1232, not(any(shape_1364, shape_1368, shape_1447))))]
#[inline(never)]
pub fn d1232(
    bytes: &[u8],
    limit: &usize,
    blocking: bool,
) -> (Result<T16Drop, DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || {
            decode_from_slice::<T16Drop>(bytes, Config { limit: Some(*limit) })
                .map_or_else(|e| (Err(e), None), |(v, n)| (Ok(v), Some(n)))
        },
        blocking,
    )
}

#[cfg(any(test, shape_1364, not(any(shape_1232, shape_1368, shape_1447))))]
#[inline(never)]
pub fn d1364(
    bytes: &[u8],
    limit: &usize,
    blocking: bool,
) -> (Result<T24Drop, DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || {
            decode_from_slice::<T24Drop>(bytes, Config { limit: Some(*limit) })
                .map_or_else(|e| (Err(e), None), |(v, n)| (Ok(v), Some(n)))
        },
        blocking,
    )
}

#[cfg(any(test, shape_1368, not(any(shape_1232, shape_1364, shape_1447))))]
#[inline(never)]
pub fn d1368(
    bytes: &[u8],
    limit: &usize,
    blocking: bool,
) -> (Result<T24Copy, DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || {
            decode_from_slice::<T24Copy>(bytes, Config { limit: Some(*limit) })
                .map_or_else(|e| (Err(e), None), |(v, n)| (Ok(v), Some(n)))
        },
        blocking,
    )
}

#[cfg(any(test, shape_1447, not(any(shape_1232, shape_1364, shape_1368))))]
#[inline(never)]
pub fn d1447(
    bytes: &[u8],
    limit: &usize,
    blocking: bool,
) -> (Result<Enum5Drop, DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || {
            decode_from_slice::<Enum5Drop>(bytes, Config { limit: Some(*limit) })
                .map_or_else(|e| (Err(e), None), |(v, n)| (Ok(v), Some(n)))
        },
        blocking,
    )
}

// Keep the same ThinLTO instantiation multiplicity as RE-001-node115-foundation-blocking
// so `tokio::runtime::context::with_scheduler` and `Reset::drop` remain out-of-line.
macro_rules! capture {
    ($m:ident, $n:literal) => {
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn more(v: [&u64; 3], blocking: bool) -> [u64; $n] {
                maybe_block_in_place(move || additional(v), blocking)
            }
            #[inline(never)]
            fn additional(v: [&u64; 3]) -> [u64; $n] {
                black_box([*v[0] + *v[1] + *v[2]; $n])
            }
        }
    };
}

capture!(pack1, 8);
capture!(pack2, 9);
capture!(pack3, 10);
capture!(pack4, 11);
capture!(pack5, 12);

#[inline(never)]
pub fn retain() {
    #[cfg(shape_1232)]
    black_box(d1232 as fn(_, _, _) -> _);
    #[cfg(shape_1364)]
    black_box(d1364 as fn(_, _, _) -> _);
    #[cfg(shape_1368)]
    black_box(d1368 as fn(_, _, _) -> _);
    #[cfg(shape_1447)]
    black_box(d1447 as fn(_, _, _) -> _);
    #[cfg(not(any(shape_1232, shape_1364, shape_1368, shape_1447)))]
    {
        black_box(d1232 as fn(_, _, _) -> _);
        black_box(d1364 as fn(_, _, _) -> _);
        black_box(d1368 as fn(_, _, _) -> _);
        black_box(d1447 as fn(_, _, _) -> _);
    }
    black_box(pack1::more as fn(_, _) -> _);
    black_box(pack2::more as fn(_, _) -> _);
    black_box(pack3::more as fn(_, _) -> _);
    black_box(pack4::more as fn(_, _) -> _);
    black_box(pack5::more as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn decoder_and_result_layouts_match_node115_frames() {
        assert_eq!(size_of::<DecodeError>(), 32);
        assert_eq!(size_of::<DecoderImpl<'_>>(), 40);
        assert_eq!(size_of::<T16Drop>(), 16);
        assert_eq!(size_of::<T24Drop>(), 24);
        assert_eq!(size_of::<T24Copy>(), 24);
        assert_eq!(size_of::<Enum5Drop>(), 48);
        assert_eq!(size_of::<(Result<T16Drop, DecodeError>, Option<usize>)>(), 48);
        assert_eq!(size_of::<(Result<T24Drop, DecodeError>, Option<usize>)>(), 48);
        assert_eq!(size_of::<(Result<T24Copy, DecodeError>, Option<usize>)>(), 48);
        assert_eq!(size_of::<(Result<Enum5Drop, DecodeError>, Option<usize>)>(), 64);
    }

    #[test]
    fn decode_from_slice_counts_consumed_bytes_and_rejects_underflow() {
        struct TakeThree;
        impl Decode for TakeThree {
            fn decode(dec: &mut DecoderImpl<'_>) -> Result<Self, DecodeError> {
                if dec.reader.slice.len() < 3 {
                    return Err(DecodeError::UnexpectedEnd { additional: 3 });
                }
                dec.reader.slice = &dec.reader.slice[3..];
                Ok(TakeThree)
            }
        }
        let (_, used) = decode_from_slice::<TakeThree>(&[1, 2, 3, 4, 5], Config { limit: Some(16) })
            .expect("decode succeeds");
        assert_eq!(used, 3);
        assert!(matches!(
            decode_from_slice::<TakeThree>(&[1, 2], Config { limit: Some(16) }),
            Err(DecodeError::UnexpectedEnd { additional: 3 })
        ));
    }

    #[test]
    fn blocking_false_and_true_dispatch_semantics() {
        let ct = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let (res, used) = ct.block_on(async { d1368(&[0u8; 8], &64, false) });
        assert!(res.is_ok());
        assert_eq!(used, Some(0));

        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("multi_thread runtime");
        let (res_mt, used_mt) = mt.block_on(async {
            tokio::spawn(async { d1447(&[0u8; 8], &64, true) })
                .await
                .expect("join")
        });
        assert!(res_mt.is_ok());
        assert_eq!(used_mt, Some(0));
    }
}

/// The generic decode of typed.rs, as d1232 to d1447 above but for any D.
pub fn decode<D: Decode>(bytes: &[u8], limit: &usize, blocking: bool) -> (Result<D, DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || {
            decode_from_slice::<D>(bytes, Config { limit: Some(*limit) })
                .map_or_else(|e| (Err(e), None), |(v, n)| (Ok(v), Some(n)))
        },
        blocking,
    )
}
