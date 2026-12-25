#![no_std]

//! The bounded unsigned remainder leaf observed at node #115 `0x63bfbc0`.
//!
//! This preserves the target's reciprocal-multiply quotient calculation while
//! projecting the arithmetic used by both wait sites in the caller at 0x6367e60.

const DIVISOR: u64 = 1_000_000_000;
const RECIPROCAL: u64 = 0x0044_b82f_a09b_5a53;

/// Returns the unsigned input modulo one billion.
///
/// The calculation mirrors the target's reciprocal multiplication: it shifts
/// the input by nine, multiplies by the observed reciprocal, extracts the
/// quotient from product bits 75 and above, then subtracts the quotient times
/// one billion. The target packet proves this quotient is exact for every
/// `u64` input.
#[must_use]
pub fn remainder(value: u64) -> u64 {
    value - seconds(value) * DIVISOR
}

fn seconds(value: u64) -> u64 {
    let shifted = u128::from(value >> 9);
    let product = shifted * u128::from(RECIPROCAL);
    (product >> 75) as u64
}

/// Projects the wait choice at #115 0x6368080 and 0x63686c8.
///
/// Supply the two raw gettimeofday words and the requested interval in
/// nanoseconds. Only the original all-ones interval selects an untimed wait
/// (None). A finite interval has a 100 ms floor. Arithmetic wraps before
/// splitting the deadline into (seconds, nanoseconds), even if the resulting
/// word is all ones. This does not perform a wait or update scheduler state.
#[must_use]
pub fn wait_deadline(sec: u64, usec: u64, interval_ns: u64) -> Option<(u64, u64)> {
    if interval_ns == u64::MAX {
        return None;
    }
    let now = timeval_ns(sec, usec);
    let end = now.wrapping_add(interval_ns.max(MIN_WAIT_NS));
    Some((seconds(end), remainder(end)))
}

const MIN_WAIT_NS: u64 = 100_000_000;

/// Projects the entire interval query at #115 0x63c0450. The first
/// callback has already returned. Read the enable byte only for a nonzero
/// result, then query the second source only if enabled. Closures allow
/// the caller to preserve the observed ordering without a native layout.
#[must_use]
pub fn paired_interval(
    first: u64,
    enabled: impl FnOnce() -> u8,
    second: impl FnOnce() -> u64,
) -> u64 {
    if first == 0 || enabled() == 0 {
        first
    } else {
        first.min(second())
    }
}

/// Logical mutex observations at #115 0x63611b4. The owner word
/// records the last context even after unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisitLock {
    pub switches: u64,
    pub last: u64,
    pub acquisitions: u64,
    pub busy: u8,
}

impl VisitLock {
    fn acquired(&mut self, context: u64) {
        self.acquisitions = self.acquisitions.wrapping_add(1);
        if self.last != context {
            self.switches = self.switches.wrapping_add(1);
            self.last = context;
        }
    }
}

/// Requests issued by the visit before the interval query. Read counts
/// after unlock. Only Pages and DecayMillis consume the supplied word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisitStep {
    Purge,
    Unlock,
    Pages(usize),
    DecayMillis,
    Decay,
    Shard,
}

/// Visit one non-null arena at #115 0x6361170 given the trylock result.
/// The callback observes the current lock statistics. Shard denotes the
/// unconditional tail dispatch, including on contention. No native locks.
pub fn visit_arena(
    lock: &mut VisitLock,
    context: u64,
    try_result: i32,
    mut step: impl FnMut(VisitStep, &VisitLock) -> u64,
) {
    use VisitStep::*;
    if try_result == 0 {
        lock.acquired(context);
        step(Purge, lock);
        lock.busy = 0;
        step(Unlock, lock);
        let first = step(Pages(0x9bf0), lock);
        let second = step(Pages(0xc1a8), lock);
        if first.wrapping_add(second) != 0 || step(DecayMillis, lock) as i64 > 0 {
            step(Decay, lock);
        }
    } else {
        lock.busy = 1;
    }
    step(Shard, lock);
}

/// Calls reached through the Shard step at #115 0x63c0430.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardStep {
    TryLock,
    SlowLock,
    Work,
    Unlock,
}

/// Project the enabled shard visit through #115 0x63b9440. Only TryLock
/// consumes the returned status. SlowLock may change the observed counters
/// before acquisition. It must return with the lock held.
pub fn visit_shard(
    enabled: u8,
    lock: &mut VisitLock,
    context: u64,
    mut step: impl FnMut(ShardStep, &mut VisitLock) -> i32,
) {
    use ShardStep::*;
    if enabled == 0 {
        return;
    }
    if step(TryLock, lock) != 0 {
        step(SlowLock, lock);
        lock.busy = 1;
    }
    lock.acquired(context);
    step(Work, lock);
    lock.busy = 0;
    step(Unlock, lock);
}

/// Select the raw interval at #115 0x636803b or 0x6368683 from slots
/// supplied in visit order (including nulls). The caller supplies the
/// strided traversal. A clear +0xac byte causes a visit before each
/// non-null query and continues visits after queries stop. A set byte
/// suppresses visits alone. Feed the result to [wait_plan] for flooring.
#[must_use]
pub fn scan_interval<T>(
    wake_flag: u8,
    slots: impl IntoIterator<Item = Option<T>>,
    mut visit: impl FnMut(&T),
    mut query: impl FnMut(&T) -> u64,
) -> u64 {
    let mut interval = u64::MAX;
    for slot in slots.into_iter().flatten() {
        if wake_flag == 0 {
            visit(&slot);
        }
        if interval > MIN_WAIT_NS {
            interval = interval.min(query(&slot));
        }
    }
    interval
}

/// Logical effects of the two wait selections. The stored flag is independent
/// of whether the condition variable actually receives a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitPlan {
    /// Word stored at +0xb0.
    pub wake_ns: u64,
    /// Byte stored at +0xac, true if the stored word is all ones.
    pub wake_is_max: bool,
    /// Absolute (seconds, nanoseconds) passed only to a timed wait.
    pub deadline: Option<(u64, u64)>,
}

/// Projects 0x6368080 and 0x63686c8. The wall sample uses microseconds.
/// Only a finite request consumes the separate clock-id-6 sample, whose
/// fractional word is already in nanoseconds. No system calls are made.
#[must_use]
pub fn wait_plan(wall: (u64, u64), clock6: (u64, u64), interval_ns: u64) -> WaitPlan {
    let deadline = wait_deadline(wall.0, wall.1, interval_ns);
    let wake_ns = if deadline.is_some() {
        clock6
            .0
            .wrapping_mul(DIVISOR)
            .wrapping_add(clock6.1)
            .wrapping_add(interval_ns.max(MIN_WAIT_NS))
    } else {
        u64::MAX
    };
    WaitPlan {
        wake_ns,
        wake_is_max: wake_ns == u64::MAX,
        deadline,
    }
}

fn timeval_ns(sec: u64, usec: u64) -> u64 {
    sec.wrapping_mul(DIVISOR)
        .wrapping_add(usec.wrapping_mul(1_000))
}

/// Projects the +0xc8 counter after either wait returns at 0x6368132 or
/// 0x636876e. Each pair is (seconds, microseconds) from gettimeofday.
/// Compare the converted words as unsigned before subtracting. A backward
/// clock or a conversion crossing the word boundary contributes nothing.
#[must_use]
pub fn wait_total_ns(total: u64, before: (u64, u64), after: (u64, u64)) -> u64 {
    let start = timeval_ns(before.0, before.1);
    let end = timeval_ns(after.0, after.1);
    total.wrapping_add(end.saturating_sub(start))
}

/// Logical prefix of the #115 slow-lock statistics at 0x63bf720.
/// Waiters models one serialized trace, not a synchronization primitive.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SlowStats {
    pub total_ns: u64,
    pub longest_ns: u64,
    pub waits: u64,
    pub retries_won: u64,
    pub peak: u32,
    pub waiters: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimedStep {
    Clock,
    Retry,
    Block,
}

/// Fallback after spin exhaustion or a single CPU. Clock supplies a
/// successful clock-id-6 (seconds, nanoseconds) sample. Retry consumes
/// the low 32 bits of the first word. Block must return holding the mutex.
/// The caller at 0x63b94b8 separately sets busy on either return.
pub fn timed_lock(
    stats: &mut SlowStats,
    busy: &mut u8,
    mut step: impl FnMut(TimedStep, &mut SlowStats, u8) -> (u64, u64),
) {
    use TimedStep::*;
    let ns = |(s, n): (u64, u64)| s.wrapping_mul(DIVISOR).wrapping_add(n);
    let start = ns(step(Clock, stats, *busy));
    stats.waiters = stats.waiters.wrapping_add(1);
    let queued = stats.waiters;
    if step(Retry, stats, *busy).0 as u32 == 0 {
        stats.waiters = stats.waiters.wrapping_sub(1);
        stats.retries_won = stats.retries_won.wrapping_add(1);
        return;
    }
    step(Block, stats, *busy);
    *busy = 1;
    stats.waiters = stats.waiters.wrapping_sub(1);
    let elapsed = ns(step(Clock, stats, *busy)).saturating_sub(start);
    stats.waits = stats.waits.wrapping_add(1);
    stats.total_ns = stats.total_ns.wrapping_add(elapsed);
    stats.longest_ns = stats.longest_ns.max(elapsed);
    stats.peak = stats.peak.max(queued);
}

/// Apply a complete mutex_max_spin value after key dispatch (#115 0x634aec7).
/// The slice ends at the option boundary. Failed conversions and values
/// below -1 leave the current budget untouched.
pub fn set_spin_limit(limit: &mut i64, value: &[u8]) -> bool {
    let mut digits = value;
    while matches!(digits.first(), Some(9..=13 | 32)) {
        digits = &digits[1..];
    }
    let negative = digits.first() == Some(&b'-');
    if negative || digits.first() == Some(&b'+') {
        digits = &digits[1..];
    }
    let base = match digits {
        [b'0', b'x' | b'X', ..] => {
            digits = &digits[2..];
            16
        }
        [b'0', ..] => 8,
        _ => 10,
    };
    if digits.is_empty() {
        return false;
    }
    let mut magnitude = 0u64;
    for &byte in digits {
        let Some(digit) = char::from(byte).to_digit(base) else {
            return false;
        };
        // 0x63be84f and 0x63be878 compare the wrapped sum to its predecessor.
        let next = magnitude
            .wrapping_mul(u64::from(base))
            .wrapping_add(digit.into());
        if next < magnitude {
            return false;
        }
        magnitude = next;
    }
    let signed = if negative {
        magnitude.wrapping_neg()
    } else {
        magnitude
    } as i64;
    if signed < -1 {
        return false;
    }
    *limit = signed;
    true
}

/// Read opt.mutex_max_spin (#115 0x6370d10). The output models up to
/// eight writable bytes, independent of the caller's declared size.
/// A write request takes precedence over all output handling.
pub fn read_spin_limit(
    limit: i64,
    output: Option<&mut [u8; 8]>,
    length: Option<&mut usize>,
    new_present: bool,
    new_length: usize,
) -> i32 {
    if new_present || new_length != 0 {
        return 1;
    }
    if let (Some(dst), Some(size)) = (output, length) {
        let copied = (*size).min(8);
        dst[..copied].copy_from_slice(&limit.to_le_bytes()[..copied]);
        if *size != 8 {
            *size = copied;
            return 22;
        }
    }
    0
}

/// CPU word consumed by spin_lock, from #115 0x634f2c4..0x634f30c.
/// Supply the initial scratch image explicitly. The affinity status is
/// discarded even on failure, so do not assume a zero mask on that path.
#[must_use]
pub fn spin_cpu_count(
    mask: &mut [u8; 128],
    affinity: impl FnOnce(i32, &mut [u8; 128]) -> i32,
    count: impl FnOnce(&[u8; 128]) -> i32,
) -> u32 {
    let _ = affinity(0, mask);
    match count(mask) {
        -1 => 1,
        cpus => cpus as u32,
    }
}

/// Inputs read by the spin prefix at #115 0x63bf680. Pause samples the
/// busy byte after a pause. Try returns a pthread status. Limit reads the
/// signed spin limit afresh after each unsuccessful or skipped attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpinStep {
    Pause,
    Try,
    Limit,
}

/// Returns true on acquisition, false when the caller must run timed_lock.
/// A persistent -1 limit requires eventual success for this to terminate.
#[must_use]
pub fn spin_lock(cpus: u32, stats: &mut SlowStats, mut step: impl FnMut(SpinStep) -> i64) -> bool {
    use SpinStep::*;
    if cpus == 1 {
        return false;
    }
    let mut index = 0i64;
    loop {
        if step(Pause) as u8 == 0 && step(Try) as i32 == 0 {
            stats.retries_won = stats.retries_won.wrapping_add(1);
            return true;
        }
        let limit = step(Limit);
        if limit != -1 && limit <= index {
            return false;
        }
        index = index.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        paired_interval, remainder, scan_interval, wait_deadline, wait_plan, wait_total_ns,
    };

    #[test]
    fn floor_stops_queries_but_not_visits() {
        let mut visits = 0;
        let slots = [None, Some(100_000_000), Some(1)];
        let interval = scan_interval(
            0,
            slots,
            |_| visits += 1,
            |&x| {
                assert_ne!(x, 1);
                x
            },
        );
        assert_eq!((visits, interval), (2, 100_000_000));
        assert_eq!(scan_interval(2, slots, |_| panic!(), |&x| x), interval);
        assert_eq!(
            scan_interval(0, [None::<u64>], |_| panic!(), |_| panic!()),
            u64::MAX
        );
    }

    #[test]
    fn interval_queries_are_lazy_and_unsigned() {
        assert_eq!(paired_interval(0, || panic!(), || panic!()), 0);
        assert_eq!(paired_interval(7, || 0, || panic!()), 7);
        assert_eq!(paired_interval(u64::MAX, || 128, || 5), 5);
        assert_eq!(paired_interval(7, || 1, || 0), 0);
        assert_eq!(paired_interval(7, || 1, || 1 << 63), 7);
    }

    #[test]
    fn stored_sentinel_does_not_cancel_a_timed_wait() {
        let timed = wait_plan((5, 100), (0, 1), u64::MAX - 1);
        assert!(timed.wake_is_max);
        assert_eq!(timed.wake_ns, u64::MAX);
        assert_eq!(timed.deadline, Some((5, 99_998)));
        let untimed = wait_plan((5, 100), (0, 1), u64::MAX);
        assert_eq!(untimed.wake_ns, timed.wake_ns);
        assert!(untimed.wake_is_max);
        assert_eq!(untimed.deadline, None);
    }

    #[test]
    fn clock6_has_nanosecond_precision_and_wraps() {
        let plan = wait_plan((7, 950_000), (2, 7), 0);
        assert_eq!(plan.deadline, Some((8, 50_000_000)));
        assert_eq!(plan.wake_ns, 2_100_000_007);
        assert!(!plan.wake_is_max);
        let wrapped = wait_plan((0, 0), (0, 2), u64::MAX - 1);
        assert_eq!(wrapped.wake_ns, 0);
        assert!(!wrapped.wake_is_max);
    }

    #[test]
    fn elapsed_only_advances_on_unsigned_increase() {
        assert_eq!(wait_total_ns(7, (1, 0), (0, 999_999)), 7);
        assert_eq!(wait_total_ns(7, (1, 0), (1, 0)), 7);
        assert_eq!(wait_total_ns(u64::MAX, (0, 999_999), (1, 0)), 999);
        assert_eq!(wait_total_ns(7, (u64::MAX, 0), (0, 0)), 7);
        assert_eq!(
            wait_total_ns(0, (0, 0), (u64::MAX, 0)),
            0u64.wrapping_sub(1_000_000_000)
        );
    }

    #[test]
    fn floors_before_splitting_across_a_second() {
        assert_eq!(wait_deadline(7, 900_000, 99_999_999), Some((8, 0)));
        assert_eq!(wait_deadline(7, 900_000, 100_000_000), Some((8, 0)));
        assert_eq!(wait_deadline(7, 900_000, 100_000_001), Some((8, 1)));
    }

    #[test]
    fn distinguishes_sentinel_from_deadline_and_wrap() {
        assert_eq!(wait_deadline(0, 1, u64::MAX), None);
        assert_eq!(
            wait_deadline(0, 1, u64::MAX - 1_000),
            Some((18_446_744_073, 709_551_615))
        );
        assert_eq!(wait_deadline(0, 1, u64::MAX - 999), Some((0, 0)));
    }

    #[test]
    fn handles_divisor_boundaries() {
        for value in [0, 1, 999_999_998, 999_999_999, 1_000_000_000, 1_000_000_001] {
            assert_eq!(remainder(value), value % 1_000_000_000);
        }
    }

    #[test]
    fn handles_the_u64_upper_boundary() {
        for value in [u64::MAX - 2, u64::MAX - 1, u64::MAX] {
            assert_eq!(remainder(value), value % 1_000_000_000);
        }
    }

    #[test]
    fn checks_values_around_quotient_boundaries() {
        let max_q = u64::MAX / 1_000_000_000;
        for q in [0, 1, 2, 3, 127, 128, 129, max_q - 1, max_q] {
            let base = q * 1_000_000_000;
            for delta in [0, 1, 999_999_999] {
                if let Some(value) = base.checked_add(delta) {
                    assert_eq!(remainder(value), value % 1_000_000_000);
                }
            }
        }
    }

    #[test]
    fn agrees_with_integer_remainder_for_deterministic_full_width_samples() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            assert_eq!(remainder(state), state % 1_000_000_000);
        }
    }
}
