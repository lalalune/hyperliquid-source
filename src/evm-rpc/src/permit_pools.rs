//! Shared permit pools for the #115 expensive-call limiter.
//! The caller supplies file tracking, semaphore construction and locking.

use crate::limiter::{LimiterSelector, MAX_PERMIT_COUNT};
use std::sync::Arc;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PoolConfig {
    pub count: usize,
    pub timeout: f64,
}

pub trait ConfigTracker {
    fn root() -> &'static String;
    #[track_caller]
    fn open(path: (String, bool)) -> Self;
    #[track_caller]
    fn reload(&mut self) -> bool;
    /// Each access can report the last load error.
    fn config(&self) -> &[PoolConfig; 2];
}

pub trait PermitPool {
    fn new(permits: usize) -> Self;
}

#[repr(C)]
pub struct PermitPools<T, P> {
    tracker: T,
    slots: [(Arc<P>, usize); 2],
}

impl<T: ConfigTracker, P: PermitPool> PermitPools<T, P> {
    #[inline(always)]
    fn path() -> (String, bool) {
        const SUFFIX: &str = "";
        const NAME: &str = "evm_rpc_config";
        (
            format!(
                "{}{}/file_mod_time_tracker/{}.json",
                *T::root(),
                SUFFIX,
                NAME
            ),
            false,
        )
    }

    #[inline(always)]
    fn slot(count: usize) -> (Arc<P>, usize) {
        let n = count.min(MAX_PERMIT_COUNT);
        (Arc::new(P::new(n)), n)
    }

    /// #115 0x175ceb0 reads the configuration separately for each pool.
    pub fn construct<R>(wrap: impl FnOnce(Self) -> R) -> R {
        let path = Self::path();
        let tracker = T::open(path);
        let calls = Self::slot(tracker.config()[0].count);
        let call_limit = calls.1;
        let logs = Self::slot(tracker.config()[1].count);
        wrap(Self {
            tracker,
            slots: [(calls.0, call_limit), logs],
        })
    }

    fn refresh(slot: &mut (Arc<P>, usize), config: PoolConfig) {
        let n = config.count.min(MAX_PERMIT_COUNT);
        if n != slot.1 {
            *slot = (Arc::new(P::new(n)), n);
        }
    }

    /// #115 0x175d250. A count change starts a new pool without invalidating
    /// existing handles. A timeout change alone preserves pool identity.
    pub fn select(&mut self, selector: LimiterSelector) -> (Arc<P>, f64) {
        if self.tracker.reload() {
            let config = self.tracker.config();
            Self::refresh(&mut self.slots[0], config[0]);
            Self::refresh(&mut self.slots[1], config[1]);
        }
        let pool = self.slots[selector as usize].0.clone();
        let config = self.tracker.config();
        let timeout = match selector {
            LimiterSelector::CallOrEstimateGas => config[0].timeout,
            LimiterSelector::FilterLogs => config[1].timeout,
        };
        (pool, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, sync::LazyLock};
    use LimiterSelector::{CallOrEstimateGas, FilterLogs};

    struct Pool(usize);
    impl PermitPool for Pool {
        fn new(n: usize) -> Self {
            Self(n)
        }
    }

    struct Tracker {
        current: [PoolConfig; 2],
        next: Option<[PoolConfig; 2]>,
        reads: Cell<usize>,
    }

    impl ConfigTracker for Tracker {
        fn root() -> &'static String {
            static ROOT: LazyLock<String> = LazyLock::new(|| "example".into());
            &ROOT
        }

        fn open((path, flag): (String, bool)) -> Self {
            assert_eq!(path, "example/file_mod_time_tracker/evm_rpc_config.json");
            assert!(!flag);
            Self {
                current: [
                    PoolConfig {
                        count: usize::MAX,
                        timeout: 1.5,
                    },
                    PoolConfig {
                        count: 0,
                        timeout: 3.0,
                    },
                ],
                next: None,
                reads: Cell::new(0),
            }
        }

        fn reload(&mut self) -> bool {
            if let Some(next) = self.next.take() {
                self.current = next;
                true
            } else {
                false
            }
        }

        fn config(&self) -> &[PoolConfig; 2] {
            self.reads.set(self.reads.get() + 1);
            &self.current
        }
    }

    #[test]
    fn clipped_counts_and_independent_timeout_selection() {
        let mut pools = PermitPools::<Tracker, Pool>::construct(|p| p);
        assert_eq!(pools.tracker.reads.get(), 2);
        let (calls, timeout) = pools.select(CallOrEstimateGas);
        assert_eq!((calls.0, timeout), (0x1fff_ffff_ffff_ffff, 1.5));
        assert_eq!(pools.tracker.reads.get(), 3);
        let (logs, timeout) = pools.select(FilterLogs);
        assert_eq!((logs.0, timeout), (0, 3.0));

        pools.tracker.next = Some([
            PoolConfig {
                count: MAX_PERMIT_COUNT,
                timeout: 2.0,
            },
            PoolConfig {
                count: 7,
                timeout: 0.0,
            },
        ]);
        let (same, timeout) = pools.select(CallOrEstimateGas);
        assert_eq!(pools.tracker.reads.get(), 6);
        assert!(Arc::ptr_eq(&calls, &same));
        assert_eq!(timeout, 2.0);
        let (new, timeout) = pools.select(FilterLogs);
        assert!(!Arc::ptr_eq(&logs, &new));
        assert_eq!((logs.0, new.0, timeout), (0, 7, 0.0));
    }

    #[test]
    fn reload_updates_both_slots_before_cloning_and_preserves_old_handles() {
        let mut pools = PermitPools::<Tracker, Pool>::construct(|p| p);
        let old = pools.select(CallOrEstimateGas).0;
        pools.tracker.next = Some(
            [PoolConfig {
                count: 1,
                timeout: -0.0,
            }; 2],
        );
        let (calls, timeout) = pools.select(CallOrEstimateGas);
        assert_eq!(timeout.to_bits(), (-0.0_f64).to_bits());
        let logs = pools.select(FilterLogs).0;
        assert_eq!((calls.0, logs.0), (1, 1));
        assert!(!Arc::ptr_eq(&calls, &logs));
        assert_eq!(Arc::strong_count(&old), 1);
        assert_eq!(old.0, MAX_PERMIT_COUNT);
        pools.tracker.current[0].count = 9;
        // A false reload bypasses both count comparisons.
        assert!(Arc::ptr_eq(&calls, &pools.select(CallOrEstimateGas).0));
    }
}
