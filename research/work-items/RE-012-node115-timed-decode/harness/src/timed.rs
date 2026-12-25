//! Timed decoders: the decode of net_utils typed.rs (maybe_block_in_place) between two clock reads.
use crate::typed::*;
use std::{hint::black_box, time::Instant};

macro_rules! timed {
    ($name:ident, $t:ty) => {
        #[inline(never)]
        pub fn $name(bytes: &[u8], limit: usize, blocking: bool) -> Result<$t, DecodeError> {
            let limit = &limit;
            let start = Instant::now();
            let (decoded, _) = decode::<$t>(bytes, limit, blocking);
            let _elapsed = start.elapsed();
            if blocking {
                let _ = node115_base::build_mode::cached_arguments();
            }
            decoded
        }
    };
}

timed!(t1232, T16Drop);
timed!(t1364, T24Drop);
timed!(t1368, T24Copy);
timed!(t1447, Enum5Drop);

/// The same wrapper around the 160-byte decode of wave2 (node 0x4e483d0).
#[inline(never)]
pub fn t898(bytes: &[u8], limit: u64, blocking: bool) -> Result<crate::w2::T160, crate::w2::DecodeError> {
    let limit = &limit;
    let start = Instant::now();
    let (decoded, _) = maybe_block_in_place(
        move || match crate::w2::decode_160(bytes, 1, *limit) {
            Ok((v, n)) => (Ok(v), Some(n)),
            Err(e) => (Err(e), None),
        },
        blocking,
    );
    let _elapsed = start.elapsed();
    if blocking {
        let _ = node115_base::build_mode::cached_arguments();
    }
    decoded
}

pub fn retain() {
    black_box(t898 as fn(_, _, _) -> _);
    black_box(t1232 as fn(_, _, _) -> _);
    black_box(t1364 as fn(_, _, _) -> _);
    black_box(t1368 as fn(_, _, _) -> _);
    black_box(t1447 as fn(_, _, _) -> _);
}
