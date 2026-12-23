// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod lock;
pub mod model;
pub mod reads;

fn main() {
    reads::keep();
}

#[cfg(test)]
mod tests {
    use super::lock::{Lock, Site, Tracking};
    use parking_lot::RwLock;
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;

    fn make_lock<S>(value: S, tracking: Option<Tracking>) -> Lock<S> {
        Lock {
            prefix: [0; 5],
            tracking,
            rest: [0; 174],
            sample: false,
            inner: RwLock::new(value),
            enabled: false,
        }
    }

    #[test]
    fn untracked_read_returns_value() {
        let lock = make_lock(42u64, None);
        let site = Site { fln: "test.rs", line: 1 };
        assert_eq!(lock.compute_read(|v| *v + 1, site), 43);
    }

    #[test]
    fn tracked_read_returns_value_and_releases_guard() {
        let tr = Tracking {
            samples: [0; 30],
            writer: AtomicU64::new(0),
            origin: Instant::now(),
        };
        let lock = make_lock(7u64, Some(tr));
        let site = Site { fln: "test.rs", line: 2 };
        assert_eq!(lock.compute_read(|v| *v * 3, site), 21);
        assert_eq!(lock.compute_read(|v| *v, site), 7);
    }

    #[test]
    fn guard_released_on_reader_panic() {
        let lock = make_lock(99u64, None);
        let site = Site { fln: "test.rs", line: 3 };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lock.compute_read::<u64>(|_| panic!("boom"), site)
        }));
        assert!(res.is_err());
        assert_eq!(lock.compute_read(|v| *v, site), 99);
    }
}
