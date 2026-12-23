//! Node #115 rate accounting. The native IP path at 0x59db3a0 charges
//! rejected requests. The legacy facade adds a separate global allowance.

use node115_base::bucket_guard::BucketGuard;
use node115_base::time::NaiveDateTime;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AlertConfig {
    pub bucket_limit_mult_threshold: f64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            bucket_limit_mult_threshold: 2.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    AllowedWithAlert,
    RejectedPerIp,
    RejectedPerIpWithAlert,
    RejectedGlobal,
}

/// Optional configuration reloaded between clearing usage and the first-rejection set.
pub trait LimitSource {
    fn multiplier(&self) -> u64;
    #[track_caller]
    fn refresh(&mut self);
}

impl LimitSource for u64 {
    fn multiplier(&self) -> u64 {
        *self
    }

    fn refresh(&mut self) {}
}

/// One per-key counter pair at the end of a 40-byte IP entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Usage {
    pub amount: u64,
    pub requests: u64,
}

/// The entry callback runs at most once per key and UTC bucket.
pub trait ExcessObserver<K> {
    fn exceeded(&mut self, start: NaiveDateTime, key: K);
}

impl<K> ExcessObserver<K> for fn(NaiveDateTime, K) {
    fn exceeded(&mut self, start: NaiveDateTime, key: K) {
        self(start, key);
    }
}

#[derive(Clone, Debug)]
#[repr(C)]
pub struct RateBuckets<K, C = u64, O = fn(NaiveDateTime, K)> {
    alert: Option<AlertConfig>,
    name: String,
    source: Option<C>,
    observer: Option<O>,
    usage: HashMap<K, Usage>,
    window: BucketGuard,
    exempt: fn(K) -> bool,
    over_multiplier: HashMap<K, u64>,
    rejected: HashSet<K>,
    alerts: HashMap<K, u64>,
}

impl<K: Hash + Eq + Copy, C: LimitSource, O> RateBuckets<K, C, O> {
    pub fn new(
        name: String,
        seconds: std::num::NonZeroU64,
        exempt: fn(K) -> bool,
        alert: Option<AlertConfig>,
        source: Option<C>,
        observer: Option<O>,
    ) -> Self {
        // The constructor caps the interval before converting to milliseconds.
        let bucket_millis = seconds.get().min(0x2a300) * 1_000;
        Self {
            alert,
            name,
            source,
            observer,
            usage: HashMap::new(),
            window: BucketGuard {
                bucket_millis,
                last_bucket: 0x757b12c00 / bucket_millis,
            },
            exempt,
            over_multiplier: HashMap::new(),
            rejected: HashSet::new(),
            alerts: HashMap::new(),
        }
    }

    pub fn usage(&self, key: &K) -> Option<Usage> {
        self.usage.get(key).copied()
    }

    pub fn alert_limit(&self, key: &K) -> Option<u64> {
        self.alerts.get(key).copied()
    }

    pub fn multiplier_limit(&self, key: &K) -> Option<u64> {
        self.over_multiplier.get(key).copied()
    }

    #[inline(never)]
    pub fn reset(&mut self) {
        self.collect_limits(&self.over_multiplier);
        if self.alert.is_some_and(|_| !self.alerts.is_empty()) {
            self.collect_limits(&self.alerts);
        }
        self.usage.clear();
        self.over_multiplier.clear();
        self.alerts.clear();
        if let Some(source) = &mut self.source {
            source.refresh();
        }
        self.rejected.clear();
    }

    // Each of 0x5b98500 and 0x5b6e420 produces a Vec of optional
    // three-reference rows. The reset callers free this allocation
    // immediately without publishing the contents.
    #[inline(always)]
    fn collect_limits(&self, limits: &HashMap<K, u64>) {
        if !limits.is_empty() {
            let rows: Vec<_> = limits
                .iter()
                .map(|(key, limit)| self.usage.get(key).map(|usage| (key, limit, usage)))
                .collect();
            drop(rows);
        }
    }
}

impl<K: Hash + Eq + Copy, C: LimitSource, O: ExcessObserver<K>> RateBuckets<K, C, O> {
    /// Guard runs even for exempt keys. Return true for excess, as at 0x59db629.
    pub fn exceeds(&mut self, key: K, amount: u64, limit: u64, unix_millis: u64) -> bool {
        if self.window.guard(unix_millis) {
            self.reset();
        }
        self.charge(&key, amount, limit).0
    }

    /// Returns `(excess, alert_newly_raised)`. The alert map stays populated
    /// for the rest of the window (it backs `alert_limit`), so callers that
    /// surface an alert must use the second flag: keying off the map alone
    /// re-alerts on every later charge in the window.
    fn charge(&mut self, key: &K, amount: u64, limit: u64) -> (bool, bool) {
        if (self.exempt)(*key) {
            return (false, false);
        }
        let row = self.usage.entry(*key).or_default();
        row.amount = row.amount.saturating_add(amount);
        let mut alert_newly_raised = false;
        if let Some(config) = self.alert
            && row.amount as f64 > limit as f64 * config.bucket_limit_mult_threshold
        {
            // #115 0x59db54f calls HashMap::insert (0x4ef7fb0): a later
            // crossing in the window overwrites the recorded limit.
            alert_newly_raised = self.alerts.insert(*key, limit).is_none();
        }
        row.requests = row.requests.saturating_add(1);
        if let Some(source) = &self.source
            && row.amount > limit.saturating_mul(source.multiplier())
        {
            // #115 0x59db624: the same HashMap::insert, also overwriting.
            self.over_multiplier.insert(*key, limit);
        }
        if row.amount <= limit {
            return (false, alert_newly_raised);
        }
        if self.rejected.insert(*key)
            && let Some(observer) = &mut self.observer
        {
            observer.exceeded(self.window.last_bucket_start_time(), *key);
        }
        (true, alert_newly_raised)
    }
}

/// Compatibility facade with an Instant-based reset and a global byte budget.
/// The additional global gate is specific to this Rust interface.
#[derive(Debug)]
pub struct RateLimiter {
    window: Duration,
    window_start: Instant,
    per_ip_bytes_limit: u64,
    global_bytes_limit: u64,
    buckets: RateBuckets<IpAddr>,
    ip_rejected_bytes: HashMap<IpAddr, u64>,
    global_bytes: u64,
}

impl RateLimiter {
    pub fn new(
        window: Duration,
        per_ip_bytes_limit: u64,
        global_bytes_limit: u64,
        alert_config: Option<AlertConfig>,
    ) -> Self {
        // A zero window makes `maybe_reset` fire on every charge
        // (`elapsed >= 0` always), clearing the per-IP buckets and the
        // global counter before each request so neither limit ever
        // accumulates. The bucket guard below already floors its
        // interval at one second (`NonZeroU64::MIN`); floor the facade
        // window the same way.
        let window = window.max(Duration::from_secs(1));
        Self {
            window,
            window_start: Instant::now(),
            per_ip_bytes_limit,
            global_bytes_limit,
            buckets: RateBuckets::new(
                String::new(),
                std::num::NonZeroU64::new(window.as_secs()).unwrap_or(std::num::NonZeroU64::MIN),
                |_| false,
                alert_config,
                None,
                None,
            ),
            ip_rejected_bytes: HashMap::new(),
            global_bytes: 0,
        }
    }

    pub fn reset_window(&mut self, now: Instant) {
        self.buckets.reset();
        self.ip_rejected_bytes.clear();
        self.global_bytes = 0;
        self.window_start = now;
    }

    pub fn maybe_reset(&mut self, now: Instant) {
        if now.saturating_duration_since(self.window_start) >= self.window {
            self.reset_window(now);
        }
    }

    pub fn check_and_charge(&mut self, ip: IpAddr, bytes: u64, now: Instant) -> RateLimitDecision {
        self.maybe_reset(now);
        let next_global = self
            .global_bytes
            .checked_add(bytes)
            .filter(|&total| total <= self.global_bytes_limit);
        let (excess, alert_newly_raised) = match next_global {
            None => (false, false),
            Some(_) => self.buckets.charge(&ip, bytes, self.per_ip_bytes_limit),
        };
        let rejection = match next_global {
            None => RateLimitDecision::RejectedGlobal,
            Some(_) if excess && alert_newly_raised => {
                RateLimitDecision::RejectedPerIpWithAlert
            }
            Some(_) if excess => RateLimitDecision::RejectedPerIp,
            Some(total) => {
                self.global_bytes = total;
                return if alert_newly_raised {
                    RateLimitDecision::AllowedWithAlert
                } else {
                    RateLimitDecision::Allowed
                };
            }
        };
        let rejected = self.ip_rejected_bytes.entry(ip).or_default();
        *rejected = rejected.saturating_add(bytes);
        rejection
    }

    pub fn ip_bytes(&self, ip: IpAddr) -> u64 {
        self.buckets.usage(&ip).map_or(0, |row| row.amount)
    }

    pub fn ip_rejected_bytes(&self, ip: IpAddr) -> u64 {
        self.ip_rejected_bytes.get(&ip).copied().unwrap_or(0)
    }

    pub fn global_bytes(&self) -> u64 {
        self.global_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_window_does_not_reset_the_limiter_on_every_charge() {
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut limiter = RateLimiter::new(Duration::ZERO, 10, 1_000, None);
        assert_eq!(
            limiter.check_and_charge(ip, 10, now),
            RateLimitDecision::Allowed
        );
        // Same instant, same window: the first charge still counts, so
        // one more byte is over the per-IP limit instead of starting
        // from a freshly reset bucket.
        assert_eq!(
            limiter.check_and_charge(ip, 1, now),
            RateLimitDecision::RejectedPerIp
        );
        assert_eq!(limiter.ip_bytes(ip), 11);
        assert_eq!(limiter.global_bytes(), 10);
    }
    #[test]
    fn alert_fires_once_on_the_crossing_charge_not_every_later_charge() {
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut limiter = RateLimiter::new(
            Duration::from_secs(60),
            10,
            1_000,
            Some(AlertConfig {
                bucket_limit_mult_threshold: 0.5,
            }),
        );
        // 6 > 10 * 0.5 crosses the alert threshold.
        assert_eq!(
            limiter.check_and_charge(ip, 6, now),
            RateLimitDecision::AllowedWithAlert
        );
        // Later charges in the same window are plain Allowed even though
        // the alert record remains for `alert_limit`.
        assert_eq!(
            limiter.check_and_charge(ip, 1, now),
            RateLimitDecision::Allowed
        );
        assert_eq!(limiter.buckets.alert_limit(&ip), Some(10));
    }

    #[test]
    fn alert_surfaces_on_the_rejecting_charge_at_default_threshold() {
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut limiter = RateLimiter::new(
            Duration::from_secs(60),
            10,
            1_000,
            Some(AlertConfig::default()),
        );
        // 21 > 10 * 2.0 crosses the alert threshold and the per-IP limit in
        // one charge, so the alert must surface on the rejection itself.
        assert_eq!(
            limiter.check_and_charge(ip, 21, now),
            RateLimitDecision::RejectedPerIpWithAlert
        );
        // The alert fires once: later charges in the window are plain
        // rejections even though the alert record remains.
        assert_eq!(
            limiter.check_and_charge(ip, 1, now),
            RateLimitDecision::RejectedPerIp
        );
    }

    #[test]
    fn global_byte_overflow_rejects_rather_than_saturating_under_limit() {
        let now = Instant::now();
        let ip1: IpAddr = "203.0.113.7".parse().unwrap();
        let ip2: IpAddr = "203.0.113.8".parse().unwrap();
        let mut limiter = RateLimiter::new(Duration::from_secs(60), u64::MAX, u64::MAX, None);
        assert_eq!(
            limiter.check_and_charge(ip1, u64::MAX, now),
            RateLimitDecision::Allowed
        );
        // Any additional byte exceeds `u64::MAX`: must reject globally without
        // saturating back to `u64::MAX <= global_bytes_limit` or charging `ip2`.
        assert_eq!(
            limiter.check_and_charge(ip2, 1, now),
            RateLimitDecision::RejectedGlobal
        );
        assert_eq!(limiter.global_bytes(), u64::MAX);
        assert_eq!(limiter.ip_bytes(ip2), 0);
        assert_eq!(limiter.ip_rejected_bytes(ip2), 1);
    }
}

#[cfg(test)]
mod alert_threshold_tests {
    use super::*;

    #[test]
    fn alert_and_multiplier_limits_take_the_latest_crossing_limit() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut buckets: RateBuckets<IpAddr, u64> = RateBuckets::new(
            String::new(),
            std::num::NonZeroU64::new(60).unwrap(),
            |_| false,
            Some(AlertConfig {
                bucket_limit_mult_threshold: 0.5,
            }),
            Some(2),
            None,
        );
        // Crosses both thresholds at limit 10 (25 > 10 * 0.5, 25 > 10 * 2).
        assert!(buckets.exceeds(ip, 25, 10, 1_700_000_000_000));
        assert_eq!(buckets.alert_limit(&ip), Some(10));
        assert_eq!(buckets.multiplier_limit(&ip), Some(10));
        // #115 inserts at both crossings (0x59db54f, 0x59db624), so a later
        // charge that crosses again under another limit records that limit.
        assert!(buckets.exceeds(ip, 1, 5, 1_700_000_000_000));
        assert_eq!(buckets.alert_limit(&ip), Some(5));
        assert_eq!(buckets.multiplier_limit(&ip), Some(5));
    }
}
