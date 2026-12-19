//! Node #115 rate accounting. The native IP path at 0x59db3a0 charges
//! rejected requests. The legacy facade adds a separate global allowance.

use node115_base::bucket_guard::BucketGuard;
use node115_base::time::NaiveDateTime;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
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
        // A non-finite or non-positive alert threshold silently disables
        // the alert (`amount > limit * NaN` is always false) or fires it
        // on every charge (negative threshold); fall back to the default
        // multiplier instead of trusting the configured value blindly.
        let alert = alert.map(|mut config| {
            if !config.bucket_limit_mult_threshold.is_finite()
                || config.bucket_limit_mult_threshold <= 0.0
            {
                config.bucket_limit_mult_threshold =
                    AlertConfig::default().bucket_limit_mult_threshold;
            }
            config
        });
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

/// Per-IP bucket key for the facade: the canonical form
/// `IpAddr::to_canonical` gives for an IPv4-mapped address, plus the
/// IPv6 spellings that embed the same IPv4 client, folded in the same
/// order and with the same exclusions as `canonical_rate_limit_ip` in
/// info-api's router so the two limiters agree. A client reaching the
/// limiter through a translator or tunnel and directly over IPv4 would
/// otherwise hold two buckets and twice the budget by alternating
/// spellings. Other IPv6 clients keep their own bucket.
pub(crate) fn canonical_rate_limit_ip(ip: IpAddr) -> IpAddr {
    let ip = ip.to_canonical();
    if let IpAddr::V6(v6) = ip {
        let segments = v6.segments();
        // The well-known NAT64 prefix (`64:ff9b::/96`, RFC 6052) and the
        // IPv4-translated prefix (`::ffff:0:0/96`, RFC 2765 SIIT) embed
        // the same IPv4 client in the last 32 bits.
        if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
            || segments[..6] == [0x64, 0xff9b, 1, 0, 0, 0]
            || segments[..6] == [0, 0, 0, 0, 0xffff, 0]
        {
            return IpAddr::V4(Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                segments[6] as u8,
                (segments[7] >> 8) as u8,
                segments[7] as u8,
            ));
        }

        // The local-use NAT64 prefix (`64:ff9b:1::/48`, RFC 8215) embeds
        // the IPv4 client split around the zero "u" octet (RFC 6052):
        // octets 1-2 in bits 48..64, 3 in bits 72..80, 4 in bits 80..88.
        // A non-zero "u" octet is not an embedded address.
        if segments[..3] == [0x64, 0xff9b, 1]
            && segments[4] >> 8 == 0
            && (segments[5] & 0xff) == 0
            && segments[6] == 0
            && segments[7] == 0
        {
            return IpAddr::V4(Ipv4Addr::new(
                (segments[3] >> 8) as u8,
                segments[3] as u8,
                segments[4] as u8,
                (segments[5] >> 8) as u8,
            ));
        }

        // A 6to4 address (`2002::/16`, RFC 3056) embeds the site's IPv4
        // address in bits 16..48.
        if segments[0] == 0x2002 {
            return IpAddr::V4(Ipv4Addr::new(
                (segments[1] >> 8) as u8,
                segments[1] as u8,
                (segments[2] >> 8) as u8,
                segments[2] as u8,
            ));
        }

        // A Teredo address (`2001:0000::/32`, RFC 4380) carries the
        // client's external IPv4 address in the last 32 bits, XORed with
        // all ones.
        if segments[0] == 0x2001 && segments[1] == 0 {
            return IpAddr::V4(Ipv4Addr::new(
                !(segments[6] >> 8) as u8,
                !segments[6] as u8,
                !(segments[7] >> 8) as u8,
                !segments[7] as u8,
            ));
        }

        // An ISATAP interface identifier (`0000:5efe:a.b.c.d`, or
        // `0200:5efe:a.b.c.d` for a public IPv4 address, RFC 5214) embeds
        // the client's IPv4 address in the last 32 bits under any prefix.
        // Checked after 6to4 and Teredo, as in the router.
        if (segments[4] == 0 || segments[4] == 0x0200) && segments[5] == 0x5efe {
            return IpAddr::V4(Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                segments[6] as u8,
                (segments[7] >> 8) as u8,
                segments[7] as u8,
            ));
        }

        // A 6over4 address (`fe80::a.b.c.d`, RFC 2529) embeds the client's
        // IPv4 address in the low 32 bits of the link-local interface
        // identifier. `fe80::` and `fe80::1` embed no IPv4 client.
        if segments[0] == 0xfe80
            && segments[1..6] == [0; 5]
            && !(segments[6] == 0 && segments[7] <= 1)
        {
            return IpAddr::V4(Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                segments[6] as u8,
                (segments[7] >> 8) as u8,
                segments[7] as u8,
            ));
        }

        // The deprecated IPv4-compatible spelling (`::a.b.c.d`) names the
        // same client. `::` and `::1` are not the IPv4 unspecified or
        // loopback addresses and keep their own buckets.
        if segments[..6] == [0; 6] && !(segments[6] == 0 && segments[7] <= 1) {
            return IpAddr::V4(Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                segments[6] as u8,
                (segments[7] >> 8) as u8,
                segments[7] as u8,
            ));
        }
    }
    ip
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
        // An IPv4-mapped IPv6 address (`::ffff:203.0.113.7`, as a
        // dual-stack socket or a proxy header spells it) is the same
        // client as the plain IPv4 form, so keying the per-IP bucket
        // on the raw `IpAddr` gives that client two buckets and twice
        // the budget by alternating spellings — the split
        // `canonical_rate_limit_ip` in info-api's router already
        // closes for its limiter. Canonicalize the facade key the
        // same way; plain IPv6 clients keep their own bucket.
        let ip = canonical_rate_limit_ip(ip);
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
        self.buckets
            .usage(&canonical_rate_limit_ip(ip))
            .map_or(0, |row| row.amount)
    }

    pub fn ip_rejected_bytes(&self, ip: IpAddr) -> u64 {
        self.ip_rejected_bytes
            .get(&canonical_rate_limit_ip(ip))
            .copied()
            .unwrap_or(0)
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

    #[test]
    fn local_nat64_slash96_suffix_and_isatap_match_rfc6052() {
        let a_nat64: IpAddr = "64:ff9b:1::203.0.113.7".parse().unwrap();
        let a_plain: IpAddr = "203.0.113.7".parse().unwrap();
        let b_nat64: IpAddr = "64:ff9b:1::198.51.100.1".parse().unwrap();
        let b_plain: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(a_nat64), a_plain);
        assert_eq!(canonical_rate_limit_ip(b_nat64), b_plain);

        let non_zero_suffix: IpAddr = "64:ff9b:1:cb00:71:700::1".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(non_zero_suffix), non_zero_suffix);

        let isatap: IpAddr = "64:ff9b:1::5efe:203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(isatap), a_plain);

        let valid_slash48: IpAddr = "64:ff9b:1:cb00:71:700::".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(valid_slash48), a_plain);
    }
}

#[cfg(test)]
mod alert_threshold_tests {
    use super::*;

    fn buckets(threshold: f64) -> RateBuckets<IpAddr> {
        RateBuckets::new(
            String::new(),
            std::num::NonZeroU64::new(60).unwrap(),
            |_| false,
            Some(AlertConfig {
                bucket_limit_mult_threshold: threshold,
            }),
            None,
            None,
        )
    }

    #[test]
    fn non_finite_or_negative_alert_threshold_falls_back_to_default() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // NaN must not disable the alert: 25 > 10 * 2.0 (the default).
        let mut nan = buckets(f64::NAN);
        nan.exceeds(ip, 25, 10, 1_700_000_000_000);
        assert_eq!(nan.alert_limit(&ip), Some(10));
        // A negative threshold must not alert on a trivial charge.
        let mut negative = buckets(-1.0);
        negative.exceeds(ip, 1, 10, 1_700_000_000_000);
        assert_eq!(negative.alert_limit(&ip), None);
    }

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
