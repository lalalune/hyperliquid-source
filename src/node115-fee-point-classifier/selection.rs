// SPDX-License-Identifier: MIT
use node115_fee_point_classifier::Classification;

/// Which end of the adapter's interval supplies this worker's candidate bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Lower,
    Higher,
}

impl Direction {
    fn preferred(self, candidate: u64, observed: u64) -> bool {
        match self {
            Self::Lower => candidate < observed,
            Self::Higher => candidate > observed,
        }
    }

    /// Select the local failure after a classified point. Pass represents the
    /// empty accumulator. The candidate is the worker bound, not point quantity.
    /// Only the numeric bound is shared. No payload is published by this API.
    pub fn select_failure(
        self,
        previous: Classification,
        incoming: Classification,
        candidate: u64,
        shared: &core::sync::atomic::AtomicU64,
    ) -> Classification {
        use core::sync::atomic::Ordering::Relaxed;
        if incoming == Classification::Pass || self.finished(previous) {
            return previous;
        }
        if self.claim(candidate, shared.load(Relaxed), |old| {
            shared.compare_exchange(old, candidate, Relaxed, Relaxed)
        }) {
            incoming
        } else {
            previous
        }
    }

    fn claim(
        self,
        candidate: u64,
        mut observed: u64,
        mut exchange: impl FnMut(u64) -> Result<u64, u64>,
    ) -> bool {
        while self.preferred(candidate, observed) {
            match exchange(observed) {
                Ok(_) => return true,
                Err(actual) => observed = actual,
            }
        }
        candidate == observed
    }

    fn finished(self, local: Classification) -> bool {
        self == Self::Lower && local != Classification::Pass
    }

    /// Serial adapter stop test after selection, before checking range exhaustion.
    /// Supply a fresh observation of the shared bound, which may have changed.
    pub fn stop_after_point(self, local: Classification, candidate: u64, shared: u64) -> bool {
        self.finished(local) || self.preferred(shared, candidate)
    }
}

#[cfg(test)]
mod selection_tests {
    use super::Direction::*;

    #[test]
    fn failed_exchange_rechecks_actual_bound() {
        for (direction, initial, intermediate, lost) in [(Lower, 10, 8, 4), (Higher, 0, 2, 6)] {
            for (actual, expected) in [(lost, false), (5, true)] {
                let mut attempts = 0;
                assert_eq!(
                    direction.claim(5, initial, |old| {
                        attempts += 1;
                        assert_eq!(attempts, 1);
                        assert_eq!(old, initial);
                        Err(actual)
                    }),
                    expected
                );
                assert_eq!(attempts, 1);
            }
            let mut attempts = 0;
            assert!(direction.claim(5, initial, |old| {
                attempts += 1;
                match attempts {
                    1 => {
                        assert_eq!(old, initial);
                        Err(intermediate)
                    }
                    2 => {
                        assert_eq!(old, intermediate);
                        Ok(old)
                    }
                    _ => panic!("unexpected retry"),
                }
            }));
            assert_eq!(attempts, 2);
        }
    }
}
