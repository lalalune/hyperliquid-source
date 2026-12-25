//! Profiled `RwLock`, bounded metered channel, and sleep-retry utility matching
//! node #115 `net_utils/src/{rw_lock,channel,async_sleep_retry}.rs`.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub use crate::rw_lock::{CRITICAL_WRITE_THRESHOLD_MS, ProfiledRwLock, SLOW_WRITE_THRESHOLD_MS};

// --- channel.rs (`net_utils/src/channel.rs`) ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    Full,
    Empty,
    Closed,
}

#[derive(Debug)]
struct ChannelState<T> {
    queue: VecDeque<T>,
    capacity: usize,
    closed: bool,
    sent: u64,
    received: u64,
    dropped_full: u64,
}

/// Bounded multi-producer / multi-consumer channel with queue metrics.
#[derive(Debug)]
pub struct BoundedChannel<T> {
    name: String,
    state: Arc<(Mutex<ChannelState<T>>, Condvar)>,
}

impl<T> Clone for BoundedChannel<T> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            state: Arc::clone(&self.state),
        }
    }
}

impl<T> BoundedChannel<T> {
    pub fn new(name: impl Into<String>, capacity: usize) -> Self {
        // A zero capacity can never accept an item (`len >= 0` always), so
        // every send is Full and every receive waits on an empty queue;
        // floor it at one slot, as the rate limiter floors a zero window.
        let capacity = capacity.max(1);
        Self {
            name: name.into(),
            state: Arc::new((
                Mutex::new(ChannelState {
                    queue: VecDeque::with_capacity(capacity.min(1024)),
                    capacity,
                    closed: false,
                    sent: 0,
                    received: 0,
                    dropped_full: 0,
                }),
                Condvar::new(),
            )),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn try_send(&self, item: T) -> Result<(), (ChannelError, T)> {
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        if st.closed {
            return Err((ChannelError::Closed, item));
        }
        if st.queue.len() >= st.capacity {
            st.dropped_full = st.dropped_full.saturating_add(1);
            return Err((ChannelError::Full, item));
        }
        st.queue.push_back(item);
        st.sent = st.sent.saturating_add(1);
        cvar.notify_one();
        Ok(())
    }

    pub fn try_recv(&self) -> Result<T, ChannelError> {
        let (lock, _) = &*self.state;
        let mut st = lock.lock().unwrap();
        if let Some(item) = st.queue.pop_front() {
            st.received = st.received.saturating_add(1);
            return Ok(item);
        }
        if st.closed {
            Err(ChannelError::Closed)
        } else {
            Err(ChannelError::Empty)
        }
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<T, ChannelError> {
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        // An unrepresentable timeout has no deadline; wait until notified and
            // recheck the queue/closed state above.
            let deadline = Instant::now().checked_add(timeout);
        loop {
            if let Some(item) = st.queue.pop_front() {
                st.received = st.received.saturating_add(1);
                return Ok(item);
            }
            if st.closed {
                return Err(ChannelError::Closed);
            }
            match deadline {
                    Some(deadline) => {
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                            return Err(ChannelError::Empty);
                        };
                        let (next, res) = cvar.wait_timeout(st, rem).unwrap();
                        st = next;
                        if res.timed_out() && st.queue.is_empty() {
                            return if st.closed {
                                Err(ChannelError::Closed)
                            } else {
                                Err(ChannelError::Empty)
                            };
                        }
                    }
                    None => {
                        st = cvar.wait(st).unwrap();
                    }
                }
            }
        }

        pub fn close(&self) {
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.closed = true;
        cvar.notify_all();
    }

    pub fn len(&self) -> usize {
        self.state.0.lock().unwrap().queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        let st = self.state.0.lock().unwrap();
        (st.sent, st.received, st.dropped_full)
    }
}

// --- async_sleep_retry.rs (`async_sleep_retry retried `, `async_sleep_retry retries exhausted: `) ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_retries: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 5,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(5),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryExhausted<E> {
    pub attempts: usize,
    pub last_error: E,
}

impl<E: core::fmt::Display> core::fmt::Display for RetryExhausted<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "async_sleep_retry retries exhausted: {}", self.last_error)
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RetryExhausted<E> {}

/// Run `op` with bounded retries and exponential backoff (zero-sleep capable for tests).
pub fn sleep_retry<T, E, F>(policy: RetryPolicy, op: F) -> Result<(T, usize), RetryExhausted<E>>
where
    F: FnMut(usize) -> Result<T, E>,
{
    sleep_retry_with(policy, op, std::thread::sleep)
}

fn sleep_retry_with<T, E, F, S>(
    policy: RetryPolicy,
    mut op: F,
    mut sleep: S,
) -> Result<(T, usize), RetryExhausted<E>>
where
    F: FnMut(usize) -> Result<T, E>,
    S: FnMut(Duration),
{
    // In node #115 FDE 0x2a64130..0x2a64bd7, the observed retry instantiation
    // stores 2.0 seconds at descriptor +0x20 in its inline state. Sleep
    // construction at 0x2a64968..0x2a64971 loads and stores that first binary64
    // delay unchanged, without applying a maximum. The subsequent exponential
    // doubling and cap below are retained reconstruction policy; this FDE does
    // not establish those updates.
    let mut backoff = policy.initial_backoff;
    let total_attempts = policy.max_retries.saturating_add(1);
    let mut last_err = None;
    for attempt in 0..total_attempts {
        match op(attempt) {
            Ok(v) => return Ok((v, attempt)),
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 < total_attempts && !backoff.is_zero() {
                    sleep(backoff);
                    backoff = backoff.saturating_mul(2).min(policy.max_backoff);
                }
            }
        }
    }
    Err(RetryExhausted {
        attempts: total_attempts,
        last_error: last_err.expect("total_attempts >= 1"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reconstruction-only deterministic helper. Its attempt assertions repeat
    // the implementation's `saturating_add(1)`; they do not validate the native
    // `cmp rax, 1; adc rax, 0` attempt bound.
    fn failed_sleeps(policy: RetryPolicy) -> Vec<Duration> {
        let total_attempts = policy.max_retries.saturating_add(1);
        let mut attempts = Vec::new();
        let mut sleeps = Vec::new();
        let result = sleep_retry_with(
            policy,
            |attempt| {
                attempts.push(attempt);
                Err::<(), _>("busy")
            },
            |duration| sleeps.push(duration),
        );
        assert_eq!(
            result,
            Err(RetryExhausted {
                attempts: total_attempts,
                last_error: "busy",
            })
        );
        assert_eq!(attempts, (0..total_attempts).collect::<Vec<_>>());
        sleeps
    }

    #[test]
    fn target_first_sleep_is_unchanged_by_backoff_cap() {
        let two_seconds = Duration::from_secs(2);
        assert_eq!(
            failed_sleeps(RetryPolicy {
                max_retries: 1,
                initial_backoff: two_seconds,
                max_backoff: Duration::from_millis(20),
            }),
            vec![two_seconds]
        );
        assert_eq!(
            failed_sleeps(RetryPolicy {
                max_retries: 1,
                initial_backoff: two_seconds,
                max_backoff: Duration::ZERO,
            }),
            vec![two_seconds]
        );
    }

    // Later delays in these cases are reconstruction-only expectations, not
    // native-established behavior.
    #[test]
    fn reconstruction_only_deterministic_backoff_sequences_cover_boundaries() {
        let ms = Duration::from_millis;
        let near_max = Duration::MAX - Duration::from_nanos(1);
        let cases = vec![
            (
                RetryPolicy {
                    max_retries: 4,
                    initial_backoff: ms(2),
                    max_backoff: ms(9),
                },
                vec![ms(2), ms(4), ms(8), ms(9)],
            ),
            (
                RetryPolicy {
                    max_retries: 3,
                    initial_backoff: ms(5),
                    max_backoff: ms(5),
                },
                vec![ms(5), ms(5), ms(5)],
            ),
            (
                RetryPolicy {
                    max_retries: 3,
                    initial_backoff: ms(10),
                    max_backoff: ms(3),
                },
                vec![ms(10), ms(3), ms(3)],
            ),
            (
                RetryPolicy {
                    max_retries: 3,
                    initial_backoff: Duration::ZERO,
                    max_backoff: ms(5),
                },
                vec![],
            ),
            (
                RetryPolicy {
                    max_retries: 0,
                    initial_backoff: ms(1),
                    max_backoff: ms(1),
                },
                vec![],
            ),
            (
                RetryPolicy {
                    max_retries: 2,
                    initial_backoff: Duration::MAX,
                    max_backoff: Duration::MAX,
                },
                vec![Duration::MAX, Duration::MAX],
            ),
            (
                RetryPolicy {
                    max_retries: 2,
                    initial_backoff: near_max,
                    max_backoff: Duration::MAX,
                },
                vec![near_max, Duration::MAX],
            ),
        ];
        for (policy, expected) in cases {
            assert_eq!(failed_sleeps(policy), expected, "policy: {policy:?}");
        }
    }

    #[test]
    fn zero_capacity_channel_still_holds_one_item() {
        let channel = BoundedChannel::new("zero", 0);
        assert_eq!(channel.try_send(1), Ok(()));
        assert_eq!(channel.try_send(2), Err((ChannelError::Full, 2)));
        assert_eq!(channel.try_recv(), Ok(1));
        assert_eq!(channel.try_recv(), Err(ChannelError::Empty));
    }

    #[test]
    fn channel_counters_saturate_instead_of_panicking_on_overflow() {
        let channel = BoundedChannel::new("saturate", 1);
        {
            let mut st = channel.state.0.lock().unwrap();
            st.sent = u64::MAX;
            st.received = u64::MAX;
            st.dropped_full = u64::MAX;
        }
        assert_eq!(channel.try_send(1), Ok(()));
        assert_eq!(channel.try_send(2), Err((ChannelError::Full, 2)));
        assert_eq!(channel.try_recv(), Ok(1));
        assert_eq!(channel.try_send(3), Ok(()));
        assert_eq!(channel.recv_timeout(Duration::ZERO), Ok(3));
        assert_eq!(channel.stats(), (u64::MAX, u64::MAX, u64::MAX));
    }

    #[test]
    fn immediate_success_does_not_sleep() {
        let mut attempts = Vec::new();
        let mut sleeps = Vec::new();
        let result = sleep_retry_with(
            RetryPolicy {
                max_retries: 3,
                initial_backoff: Duration::MAX,
                max_backoff: Duration::MAX,
            },
            |attempt| {
                attempts.push(attempt);
                Ok::<_, &str>(7)
            },
            |duration| sleeps.push(duration),
        );
        assert_eq!(result, Ok((7, 0)));
        assert_eq!(attempts, vec![0]);
        assert!(sleeps.is_empty());
    }
}
