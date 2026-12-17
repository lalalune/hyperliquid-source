#![forbid(unsafe_code)]
//! Clean-room node #115 reconstruction of the `net_utils/src/rw_lock.rs`
//! `maybe_block_in_place` dispatch wrappers (five whole FDEs: 4x748 B + 740 B).

use std::hint::black_box;
use tokio::task::block_in_place;

#[inline(never)]
pub fn maybe_block_in_place<T, W: FnOnce() -> T>(work: W, mode: u32) -> T {
    if mode == 0 {
        work()
    } else {
        block_in_place(move || work())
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

#[track_caller]
#[inline(never)]
pub fn worker_scope_u32<F: FnOnce() -> u32>(
    inner: &[u64; 4],
    run: F,
    allow_rayon: bool,
) -> u32 {
    if black_box(false) {
        panic!(
            "worker_scope {:?} {:?} {:?}",
            inner,
            allow_rayon,
            std::panic::Location::caller()
        );
    }
    black_box(run())
}

#[repr(C)]
pub struct Cap748<'a>(pub &'a PadLock, pub &'a u64, pub &'a [u64; 2]);

#[inline(never)]
pub fn dispatch_748(v: Cap748<'_>, mode: u32) -> [u64; 7] {
    maybe_block_in_place(
        move || {
            let Cap748(lock, arg, loc) = v;
            let site = Site::Caller(*loc);
            let site_ref = &site;
            worker_scope_sret(
                &lock.inner,
                move || {
                    black_box((lock, arg, site_ref));
                    [0u64; 7]
                },
                false,
            )
        },
        mode,
    )
}

#[inline(never)]
pub fn dispatch_740(v: Cap748<'_>, mode: u32) -> u32 {
    maybe_block_in_place(
        move || {
            let Cap748(lock, arg, loc) = v;
            let site = Site::Caller(*loc);
            let site_ref = &site;
            worker_scope_u32(
                &lock.inner,
                move || {
                    black_box((lock, arg, site_ref));
                    black_box(0u32)
                },
                false,
            )
        },
        mode,
    )
}

// Keep the same ThinLTO instantiation multiplicity as RE-001-node115-foundation-blocking
// so `tokio::runtime::context::with_scheduler` remains an out-of-line call.
macro_rules! capture {
    ($m:ident, $n:literal) => {
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn more(v: [&u64; 3], mode: u32) -> [u64; $n] {
                maybe_block_in_place(move || additional(v), mode)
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
    black_box(dispatch_748 as fn(_, _) -> _);
    black_box(dispatch_740 as fn(_, _) -> _);
    black_box(pack1::more as fn(_, _) -> _);
    black_box(pack2::more as fn(_, _) -> _);
    black_box(pack3::more as fn(_, _) -> _);
    black_box(pack4::more as fn(_, _) -> _);
    black_box(pack5::more as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_zero_bypasses_tokio_even_on_current_thread_runtime() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let got = rt.block_on(async { maybe_block_in_place(|| 42u32, 0) });
        assert_eq!(got, 42);
    }

    #[test]
    fn nonzero_mode_runs_on_multithread_runtime_and_rejects_current_thread() {
        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("multi_thread runtime");
        let got = mt.block_on(async {
            tokio::spawn(async { maybe_block_in_place(|| 7u32, 1) })
                .await
                .expect("join")
        });
        assert_eq!(got, 7);

        let ct = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current_thread runtime");
        let panicked = ct.block_on(async {
            std::panic::catch_unwind(|| maybe_block_in_place(|| 9u32, 1)).is_err()
        });
        assert!(panicked);
    }

    #[test]
    fn dispatch_wrappers_execute_cleanly_in_both_modes() {
        let lock = PadLock {
            _pad: [0u8; 0x130],
            inner: [1, 2, 3, 4],
        };
        let arg = 99u64;
        let loc = [0x11u64, 0x22u64];
        assert_eq!(dispatch_748(Cap748(&lock, &arg, &loc), 0), [0u64; 7]);
        assert_eq!(dispatch_740(Cap748(&lock, &arg, &loc), 0), 0u32);
        // Outside any Tokio runtime, nonzero mode executes work directly without panicking.
        assert_eq!(dispatch_748(Cap748(&lock, &arg, &loc), 1), [0u64; 7]);
        assert_eq!(dispatch_740(Cap748(&lock, &arg, &loc), 1), 0u32);
    }
}
