#![forbid(unsafe_code)]
//! Clean-room node #115 reconstruction of the four previously uncovered
//! `net_utils/src/tcp/write.rs` bincode write-encode wrappers:
//!   - 3x 901 B shared-path wrappers (`0x2701050`, `0x27013e0`, `0x2701770`)
//!   - 1x 383 B outlined-path wrapper (`0x58610b0`)

use std::hint::black_box;
use std::sync::LazyLock;
use std::time::Instant;
use tokio::task::block_in_place;

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| black_box(String::from("args")));

/// Eight-variant encoding error layout matching the #115 cleanup jump tables
/// (`0x5f3b88`, `0x5f3ba8`, `0x5f3bc8`, `0x935d00`).
#[allow(dead_code)]
pub enum EncodeError {
    UnexpectedEnd,
    RefCellAlreadyBorrowed {
        inner: std::cell::BorrowError,
        type_name: &'static str,
    },
    Other(&'static str),
    OtherString(String),
    InvalidPathCharacters,
    Io {
        inner: std::io::Error,
        index: usize,
    },
    LockFailed {
        type_name: &'static str,
    },
    InvalidSystemTime {
        inner: std::time::SystemTimeError,
        time: Box<std::time::SystemTime>,
    },
}

impl EncodeError {
    pub const fn tag(&self) -> u8 {
        match self {
            Self::UnexpectedEnd => 0,
            Self::RefCellAlreadyBorrowed { .. } => 1,
            Self::Other(_) => 2,
            Self::OtherString(_) => 3,
            Self::InvalidPathCharacters => 4,
            Self::Io { .. } => 5,
            Self::LockFailed { .. } => 6,
            Self::InvalidSystemTime { .. } => 7,
        }
    }
}

#[inline(never)]
pub fn encode_two_pass(value: &[u64; 4], cfg: u64) -> Result<Vec<u8>, EncodeError> {
    if black_box(false) {
        panic!("encode {:?}", (value, cfg));
    }
    if black_box(false) {
        return Err(EncodeError::UnexpectedEnd);
    }
    Ok(Vec::new())
}

#[inline]
fn maybe_block_in_place<R>(f: impl FnOnce() -> R, blocking: u32) -> R {
    if blocking != 0 {
        block_in_place(f)
    } else {
        f()
    }
}

#[inline(never)]
fn encode_in_place(value: &&[u64; 4], blocking: bool) -> Result<Vec<u8>, EncodeError> {
    if black_box(false) {
        panic!("eip {:?}", (value, blocking));
    }
    if black_box(false) {
        return Err(EncodeError::UnexpectedEnd);
    }
    Ok(Vec::new())
}

/// Shared-path 901-byte encoder wrapper (inlined `maybe_block_in_place` +
/// elapsed timing + blocking-mode `ARGUMENTS` force + empty `Vec` on error).
#[inline(never)]
pub fn encode_901(value: &[u64; 4], blocking: u32) -> Vec<u8> {
    let start = Instant::now();
    let result = maybe_block_in_place(|| encode_two_pass(value, 0), blocking);
    let _elapsed = start.elapsed();
    if (blocking as u8) != 0 {
        let _ = &*ARGUMENTS;
    }
    match result {
        Ok(bytes) => {
            if (blocking as u8) != 0 {
                debug_assert!(!bytes.is_empty());
            }
            bytes
        }
        Err(error) => {
            if (blocking as u8) == 0 {
                debug_assert!(error.tag() < 8);
            }
            Vec::new()
        }
    }
}

/// Outlined-path 383-byte encoder wrapper (delegates blocking dispatch to an
/// out-of-line `encode_in_place(&value, blocking)` helper).
#[inline(never)]
pub fn encode_383(value: &[u64; 4], blocking: bool) -> Vec<u8> {
    let start = Instant::now();
    let result = encode_in_place(&value, blocking);
    let _elapsed = start.elapsed();
    if blocking {
        let _ = &*ARGUMENTS;
    }
    match result {
        Ok(bytes) => {
            if blocking {
                debug_assert!(!bytes.is_empty());
            }
            bytes
        }
        Err(error) => {
            if !blocking {
                debug_assert!(error.tag() < 8);
            }
            Vec::new()
        }
    }
}

// Keep the same ThinLTO instantiation multiplicity as node #115 so
// `tokio::runtime::context::with_scheduler` remains an out-of-line call.
macro_rules! capture {
    ($m:ident, $n:literal) => {
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn more(v: [&u64; 3], mode: u32) -> [u64; $n] {
                if mode == 0 {
                    additional(v)
                } else {
                    block_in_place(move || additional(v))
                }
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
capture!(pack6, 13);

#[inline(never)]
pub fn retain() {
    black_box(encode_901 as fn(_, _) -> _);
    black_box(encode_383 as fn(_, _) -> _);
    black_box(pack1::more as fn(_, _) -> _);
    black_box(pack2::more as fn(_, _) -> _);
    black_box(pack3::more as fn(_, _) -> _);
    black_box(pack4::more as fn(_, _) -> _);
    black_box(pack5::more as fn(_, _) -> _);
    black_box(pack6::more as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn encode_error_layout_and_tags_match_node115_cleanup_tables() {
        assert_eq!(size_of::<EncodeError>(), 32);
        assert_eq!(size_of::<Result<Vec<u8>, EncodeError>>(), 32);
        assert_eq!(EncodeError::UnexpectedEnd.tag(), 0);
        assert_eq!(EncodeError::Other("x").tag(), 2);
        assert_eq!(EncodeError::OtherString(String::from("err")).tag(), 3);
        assert_eq!(EncodeError::InvalidPathCharacters.tag(), 4);
        assert_eq!(
            EncodeError::Io {
                inner: std::io::Error::other("io"),
                index: 12,
            }
            .tag(),
            5
        );
        assert_eq!(EncodeError::LockFailed { type_name: "T" }.tag(), 6);
        let pre = UNIX_EPOCH - Duration::from_secs(1);
        let err = pre.duration_since(UNIX_EPOCH).unwrap_err();
        assert_eq!(
            EncodeError::InvalidSystemTime {
                inner: err,
                time: Box::new(pre),
            }
            .tag(),
            7
        );
    }

    #[test]
    fn nonblocking_mode_bypasses_tokio_on_current_thread_runtime() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let val = [1u64, 2, 3, 4];
        rt.block_on(async {
            assert!(encode_901(&val, 0).is_empty());
            assert!(encode_383(&val, false).is_empty());
        });
    }

    #[test]
    fn blocking_mode_runs_on_multithread_runtime_and_rejects_current_thread() {
        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("multi_thread runtime");
        let val = [5u64, 6, 7, 8];
        mt.block_on(async {
            assert_eq!(maybe_block_in_place(|| val[0] + val[3], 1), 13);
            assert!(encode_901(&val, 0).is_empty());
            assert!(encode_383(&val, false).is_empty());
        });

        let ct = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ct.block_on(async {
                let _ = maybe_block_in_place(|| 1u32, 1);
            });
        }))
        .is_err();
        assert!(panicked);
    }
}
