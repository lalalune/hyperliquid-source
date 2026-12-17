#![forbid(unsafe_code)]
//! Clean-room node #115 reconstruction of four previously uncovered
//! `net_utils` (`rw_lock.rs` and `tcp/typed.rs`) `maybe_block_in_place` FDEs:
//!   - `0x4e45700` (802 B): `net_utils/src/rw_lock.rs:125:37` `sret` wrapper with 24 B arg
//!   - `0x4e47570` (897 B): `bincode_fork::decode_from_slice` 24 B payload wrapper
//!   - `0x4e483d0` (898 B): `bincode_fork::decode_from_slice` 160 B `Vec`-niche enum wrapper
//!   - `0x4e49110` (888 B): `bincode_fork::decode_from_slice` 40 B payload wrapper

use std::hint::black_box;
use tokio::task::block_in_place;

#[inline(never)]
pub fn maybe_block_in_place<T, W: FnOnce() -> T>(work: W, blocking: bool) -> T {
    if blocking {
        block_in_place(move || work())
    } else {
        work()
    }
}

#[repr(C)]
pub struct PadLock {
    pub _pad: [u8; 0x130],
    pub inner: [u64; 4],
}

#[derive(Clone, Copy)]
pub enum Site {
    Caller([u64; 2]),
    Named(&'static str),
}

#[derive(Clone, Copy)]
pub struct Arg24<'a>(pub &'a u64, pub u64, pub u64);

#[track_caller]
#[inline(never)]
pub fn worker_scope_sret<F: FnOnce() -> [u64; 7]>(
    inner: &[u64; 4],
    run: F,
    allow_rayon: bool,
) -> [u64; 7] {
    if black_box(false) {
        panic!(
            "worker_scope {:?} {:?} {:?}",
            inner,
            allow_rayon,
            std::panic::Location::caller()
        );
    }
    run()
}

/// Complete 18-variant `DecodeError` layout (32 B, discriminants `0..=17`,
/// placing `Result<T24, DecodeError>::Ok` at tag `0x12`).
#[allow(dead_code)]
pub enum DecodeError {
    V0(usize),
    V1,
    V2,
    V3(u8, u8),
    V4(u8),
    V5(&'static str, &'static u64, u32),
    V6(usize, Option<u8>),
    V7([u8; 4]),
    V8(u8),
    V9(usize, usize),
    V10(u64),
    V11(&'static str),
    V12(&'static str),
    V13(&'static str),
    V14(String),
    V15(usize),
    V16(u64, u32),
    V17([u64; 3]),
}

/// Six-variant 160-byte enum whose variant 0 begins with a `Vec<u8>` (capacity
/// niche `0x8000000000000000..`), placing `Result<T160, DecodeError>::Err` at
/// the exact node #115 niche discriminant `0x8000000000000005`.
#[allow(dead_code)]
pub enum T160 {
    V0(Vec<u8>, [u64; 17]),
    V1([u64; 19]),
    V2([u64; 19]),
    V3([u64; 19]),
    V4([u64; 19]),
    V5([u64; 19]),
}

#[inline(never)]
pub fn decode_24(bytes: &[u8], tag: u64, limit: u64) -> Result<([u64; 3], usize), DecodeError> {
    if black_box(false) {
        panic!("{:?} {} {}", bytes, tag, limit);
    }
    if black_box(false) {
        return Err(DecodeError::V1);
    }
    Ok(([0; 3], 0))
}

#[inline(never)]
pub fn decode_40(bytes: &[u8], tag: u64, limit: u64) -> Result<([u64; 5], usize), DecodeError> {
    if black_box(false) {
        panic!("{:?} {} {}", bytes, tag, limit);
    }
    if black_box(false) {
        return Err(DecodeError::V1);
    }
    Ok(([0; 5], 0))
}

#[inline(never)]
pub fn decode_160(bytes: &[u8], tag: u64, limit: u64) -> Result<(T160, usize), DecodeError> {
    if black_box(false) {
        panic!("{:?} {} {}", bytes, tag, limit);
    }
    if black_box(false) {
        return Err(DecodeError::V1);
    }
    Ok((T160::V1([0; 19]), 0))
}

#[inline(never)]
pub fn d802<'a>(
    lock: &'a PadLock,
    arg: Arg24<'a>,
    loc: &'a [u64; 2],
    blocking: bool,
) -> [u64; 7] {
    maybe_block_in_place(
        move || {
            let inner = &lock.inner;
            let arg = arg;
            let site = Site::Caller(*loc);
            let site_ref = &site;
            worker_scope_sret(
                inner,
                move || {
                    black_box((lock, arg, site_ref));
                    [0u64; 7]
                },
                false,
            )
        },
        blocking,
    )
}

#[inline(never)]
pub fn d897(
    bytes: &[u8],
    limit: &u64,
    blocking: bool,
) -> (Result<[u64; 3], DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || match decode_24(bytes, 1, *limit) {
            Ok((v, n)) => (Ok(v), Some(n)),
            Err(e) => (Err(e), None),
        },
        blocking,
    )
}

#[inline(never)]
pub fn d888(
    bytes: &[u8],
    limit: &u64,
    blocking: bool,
) -> (Result<[u64; 5], DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || match decode_40(bytes, 1, *limit) {
            Ok((v, n)) => (Ok(v), Some(n)),
            Err(e) => (Err(e), None),
        },
        blocking,
    )
}

#[inline(never)]
pub fn d898(
    bytes: &[u8],
    limit: &u64,
    blocking: bool,
) -> (Result<T160, DecodeError>, Option<usize>) {
    maybe_block_in_place(
        move || match decode_160(bytes, 1, *limit) {
            Ok((v, n)) => (Ok(v), Some(n)),
            Err(e) => (Err(e), None),
        },
        blocking,
    )
}

// Keep the same ThinLTO instantiation multiplicity as RE-001-node115-foundation-blocking
// so `tokio::runtime::context::with_scheduler` remains an out-of-line call.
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

#[inline(never)]
pub fn retain() {
    black_box(d802 as fn(_, _, _, _) -> _);
    black_box(d897 as fn(_, _, _) -> _);
    black_box(d888 as fn(_, _, _) -> _);
    black_box(d898 as fn(_, _, _) -> _);
    black_box(pack1::more as fn(_, _) -> _);
    black_box(pack2::more as fn(_, _) -> _);
    black_box(pack3::more as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn decode_return_layouts_match_node115_frames() {
        assert_eq!(size_of::<DecodeError>(), 32);
        assert_eq!(size_of::<(Result<[u64; 3], DecodeError>, Option<usize>)>(), 48);
        assert_eq!(size_of::<(Result<[u64; 5], DecodeError>, Option<usize>)>(), 64);
        assert_eq!(size_of::<T160>(), 160);
        assert_eq!(size_of::<(Result<T160, DecodeError>, Option<usize>)>(), 176);
        assert_eq!(size_of::<Arg24<'_>>(), 24);
    }

    #[test]
    fn nonblocking_mode_bypasses_tokio_on_current_thread_runtime() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let lock = PadLock {
            _pad: [0u8; 0x130],
            inner: [1, 2, 3, 4],
        };
        let x = 7u64;
        let loc = [10u64, 20u64];
        let limit = 1024u64;
        rt.block_on(async {
            assert_eq!(d802(&lock, Arg24(&x, 2, 3), &loc, false), [0u64; 7]);
            let (r24, n24) = d897(&[1, 2, 3], &limit, false);
            assert!(r24.is_ok() && n24 == Some(0));
            let (r40, n40) = d888(&[1, 2, 3], &limit, false);
            assert!(r40.is_ok() && n40 == Some(0));
            let (r160, n160) = d898(&[1, 2, 3], &limit, false);
            assert!(r160.is_ok() && n160 == Some(0));
        });
    }

    #[test]
    fn blocking_mode_runs_on_multithread_and_rejects_current_thread() {
        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("multi_thread runtime");
        let limit = 1024u64;
        mt.block_on(async {
            let (r24, n24) = d897(&[9, 8, 7], &limit, true);
            assert!(r24.is_ok() && n24 == Some(0));
            let (r40, n40) = d888(&[9, 8, 7], &limit, true);
            assert!(r40.is_ok() && n40 == Some(0));
            let (r160, n160) = d898(&[9, 8, 7], &limit, true);
            assert!(r160.is_ok() && n160 == Some(0));
        });

        let ct = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ct.block_on(async {
                let _ = maybe_block_in_place(|| 1u32, true);
            });
        }))
        .is_err();
        assert!(panicked);
    }
}
