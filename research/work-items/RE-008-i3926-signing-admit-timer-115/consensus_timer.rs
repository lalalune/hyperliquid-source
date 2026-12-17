#![allow(dead_code)]
//! RE-008-i3926-signing-admit-timer-115: Independent clean-room Rust reconstruction of
//! Linux x86-64 node #115 `node/src/consensus/timer.rs` (`0x4eca5d0..0x4eca82c`, `604 B`).
//!
//! Target binary: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

use std::pin::Pin;
use std::time::Duration;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 112-byte (`0x70`) opaque `tokio::time::Sleep` future boundary.
#[repr(C)]
pub struct SleepOpaque([u64; 14]);

impl Drop for SleepOpaque {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn drop_sleep_opaque(p: *mut SleepOpaque);
        }
        unsafe {
            drop_sleep_opaque(self);
        }
    }
}

extern "Rust" {
    #[link_name = "tokio_time_sleep_stub"]
    fn tokio_time_sleep_stub(
        dur: Duration,
        loc: &'static core::panic::Location<'static>,
    ) -> SleepOpaque;
}

#[inline]
#[track_caller]
fn sleep_wrap(dur: Duration) -> SleepOpaque {
    unsafe { tokio_time_sleep_stub(dur, core::panic::Location::caller()) }
}

/// Consensus round/timeout timer (`Duration`, pinned boxed `Sleep`, and `fired` flag).
pub struct Timer {
    pub duration: Duration,
    pub sleep: Pin<Box<SleepOpaque>>,
    pub fired: bool,
}

/// Matches node #115 `0x4eca5d0..0x4eca82c` (`604 B`, `node/src/consensus/timer.rs:17:30`).
#[no_mangle]
pub fn timer_new(secs: f64) -> Timer {
    let duration = Duration::from_secs_f64(secs);
    let sleep = Box::pin(sleep_wrap(duration));
    Timer {
        duration,
        sleep,
        fired: false,
    }
}
