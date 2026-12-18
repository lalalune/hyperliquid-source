use net_utils::rate_limiter::{AlertConfig, ExcessObserver, LimitSource, RateBuckets, Usage};
use net_utils::{RateLimitDecision, RateLimiter};
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::{
    cell::RefCell,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU64,
    panic::Location,
    rc::Rc,
    time::{Duration, Instant},
};

const INITIAL: u64 = 0x757b12c00;
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[derive(Clone, Default)]
struct Events(Rc<RefCell<Vec<(NaiveDateTime, IpAddr)>>>);

impl ExcessObserver<IpAddr> for Events {
    fn exceeded(&mut self, start: NaiveDateTime, ip: IpAddr) {
        self.0.borrow_mut().push((start, ip));
    }
}

#[test]
fn exact_limit_rejection_and_report_once_per_utc_bucket() {
    let events = Events::default();
    let mut buckets = RateBuckets::new(
        "gossip_rpc".into(),
        NonZeroU64::new(60).unwrap(),
        |_| false,
        Some(AlertConfig {
            bucket_limit_mult_threshold: 1.0,
        }),
        Some(2_u64),
        Some(events.clone()),
    );
    let t = INITIAL / 60_000 * 60_000;
    assert!(!buckets.exceeds(IP, 1_000, 1_000, t));
    assert_eq!(buckets.alert_limit(&IP), None);
    assert!(buckets.exceeds(IP, 1_000, 1_000, t + 59_999));
    assert_eq!(buckets.multiplier_limit(&IP), None);
    assert_eq!(buckets.alert_limit(&IP), Some(1_000));
    assert!(buckets.exceeds(IP, 1, 1_000, t - 1));
    assert_eq!(buckets.multiplier_limit(&IP), Some(1_000));
    assert_eq!(
        buckets.usage(&IP),
        Some(Usage {
            amount: 2_001,
            requests: 3
        })
    );
    assert_eq!(
        events.0.borrow().as_slice(),
        &[(from_unix_millis(t).unwrap(), IP)]
    );
    assert!(buckets.exceeds(IP, 1_001, 1_000, t + 60_000));
    assert_eq!(buckets.usage(&IP).unwrap().requests, 1);
    assert_eq!(buckets.multiplier_limit(&IP), None);
    assert_eq!(
        events.0.borrow()[1],
        (from_unix_millis(t + 60_000).unwrap(), IP)
    );
}

#[test]
fn amount_and_product_saturate_and_unordered_threshold_does_not_alert() {
    let mut buckets: RateBuckets<IpAddr> = RateBuckets::new(
        "overflow".into(),
        NonZeroU64::MIN,
        |_| false,
        Some(AlertConfig {
            bucket_limit_mult_threshold: f64::NAN,
        }),
        Some(2),
        None,
    );
    assert!(buckets.exceeds(IP, u64::MAX, u64::MAX - 1, INITIAL));
    assert!(!buckets.exceeds(IP, 1, u64::MAX, INITIAL));
    assert_eq!(
        buckets.usage(&IP),
        Some(Usage {
            amount: u64::MAX,
            requests: 2
        })
    );
    assert_eq!(buckets.alert_limit(&IP), None);
    assert_eq!(buckets.multiplier_limit(&IP), None);
    assert!(!buckets.exceeds(IpAddr::V6(Ipv6Addr::LOCALHOST), 0, 0, INITIAL));
}

#[test]
fn exempt_key_still_advances_window_and_clears_usage() {
    let mut buckets: RateBuckets<IpAddr> = RateBuckets::new(
        "private".into(),
        NonZeroU64::new(600).unwrap(),
        |ip| matches!(ip, IpAddr::V4(v4) if v4.is_private()),
        None,
        None,
        None,
    );
    assert!(buckets.exceeds(IP, 1, 0, INITIAL));
    let private = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
    assert!(!buckets.exceeds(private, u64::MAX, 0, INITIAL + 600_000));
    assert_eq!(buckets.usage(&private), None);
    assert_eq!(buckets.usage(&IP), None);
}

struct Reload(u64);

impl LimitSource for Reload {
    fn multiplier(&self) -> u64 {
        self.0
    }
    fn refresh(&mut self) {
        let site = Location::caller();
        assert!(site.file().ends_with("rate_limiter.rs"));
        self.0 = 1;
    }
}

#[test]
fn twenty_byte_keys_cap_interval_refresh_and_use_strict_binary64_threshold() {
    let mut buckets: RateBuckets<[u8; 20], Reload> = RateBuckets::new(
        "addresses".into(),
        NonZeroU64::MAX,
        |_| false,
        Some(AlertConfig {
            bucket_limit_mult_threshold: 1.0,
        }),
        Some(Reload(3)),
        None,
    );
    let width = 0x2a300 * 1_000;
    let next = (INITIAL / width + 1) * width;
    let k = [0; 20];
    let mut other = k;
    other[19] = 1;
    let limit = 1_u64 << 53;
    assert!(buckets.exceeds(k, limit + 1, limit, next - 1));
    assert_eq!(buckets.alert_limit(&k), None);
    assert_eq!(buckets.multiplier_limit(&k), None);
    assert!(buckets.exceeds(k, 1, limit, next - 1));
    assert_eq!(buckets.alert_limit(&k), Some(limit));
    assert!(buckets.exceeds(other, 2, 1, next));
    assert_eq!(buckets.usage(&k), None);
    assert_eq!(buckets.alert_limit(&k), None);
    assert_eq!(buckets.multiplier_limit(&other), Some(1));
}

#[test]
fn facade_counts_rejections_without_consuming_the_global_allowance() {
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(IP, u64::MAX, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(
        limiter.check_and_charge(IP, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(IP), u64::MAX);
    assert_eq!(limiter.ip_rejected_bytes(IP), u64::MAX);
    assert_eq!(limiter.global_bytes(), 0);
}

#[test]
fn facade_mapped_and_plain_ipv4_share_one_bucket() {
    // `::ffff:203.0.113.7` (dual-stack socket / proxy spelling) is the
    // same client as `203.0.113.7`: alternating spellings must not
    // double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped());
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(mapped, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(mapped), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(mapped), 1);
    // A plain IPv6 client keeps its own bucket.
    assert_eq!(
        limiter.check_and_charge(IpAddr::V6(Ipv6Addr::LOCALHOST), 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_nat64_and_plain_ipv4_share_one_bucket() {
    // `64:ff9b::203.0.113.7` (well-known NAT64 prefix) embeds the
    // same client as `203.0.113.7`: alternating spellings must not
    // double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let nat64: IpAddr = "64:ff9b::203.0.113.7".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(nat64, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(nat64), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(nat64), 1);
    // A neighbouring prefix that merely resembles NAT64 keeps its
    // own bucket.
    let other: IpAddr = "64:ff9c::203.0.113.7".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_ipv4_translated_and_plain_ipv4_share_one_bucket() {
    // `::ffff:0:203.0.113.7` (IPv4-translated, SIIT) embeds the
    // same client as `203.0.113.7`: alternating spellings must not
    // double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let translated: IpAddr = "::ffff:0:203.0.113.7".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(translated, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(translated), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(translated), 1);
    // A neighbouring prefix that merely resembles the translated
    // prefix keeps its own bucket.
    let other: IpAddr = "::fffe:0:203.0.113.7".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_local_nat64_and_plain_ipv4_share_one_bucket() {
    // `64:ff9b:1:cb00:71:700::` is the local-use NAT64 spelling (embedded IPv4 split around the zero u octet) of `203.0.113.7`:
    // alternating spellings must not double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let embedded: IpAddr = "64:ff9b:1:cb00:71:700::".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(embedded, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(embedded), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(embedded), 1);
    // A neighbouring address that merely resembles the spelling
    // keeps its own bucket.
    let other: IpAddr = "64:ff9b:1:cb00:1071:700::".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_6to4_and_plain_ipv4_share_one_bucket() {
    // `2002:cb00:7107::` is the 6to4 prefix of `203.0.113.7`:
    // alternating spellings must not double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let six_to_four: IpAddr = "2002:cb00:7107::".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(six_to_four, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(six_to_four), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(six_to_four), 1);
    // A neighbouring prefix that merely resembles 6to4 keeps its
    // own bucket.
    let other: IpAddr = "2003:cb00:7107::".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_teredo_and_plain_ipv4_share_one_bucket() {
    // `2001:0:4136:e378:8000:63bf:34ff:8ef8` is the Teredo spelling (external IPv4 XORed with all ones in the last 32 bits) of `203.0.113.7`:
    // alternating spellings must not double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let embedded: IpAddr = "2001:0:4136:e378:8000:63bf:34ff:8ef8".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(embedded, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(embedded), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(embedded), 1);
    // A neighbouring address that merely resembles the spelling
    // keeps its own bucket.
    let other: IpAddr = "2001:1:4136:e378:8000:63bf:34ff:8ef8".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_isatap_and_plain_ipv4_share_one_bucket() {
    // `2001:db8::5efe:cb00:7107` is the ISATAP spelling (0000:5efe: interface identifier embedding the IPv4 address) of `203.0.113.7`:
    // alternating spellings must not double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let embedded: IpAddr = "2001:db8::5efe:cb00:7107".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(embedded, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(embedded), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(embedded), 1);
    // A neighbouring address that merely resembles the spelling
    // keeps its own bucket.
    let other: IpAddr = "2001:db8::5eff:cb00:7107".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_6over4_and_plain_ipv4_share_one_bucket() {
    // `fe80::cb00:7107` is the 6over4 spelling (link-local identifier embedding the IPv4 address) of `203.0.113.7`:
    // alternating spellings must not double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let embedded: IpAddr = "fe80::cb00:7107".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(embedded, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(embedded), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(embedded), 1);
    // A neighbouring address that merely resembles the spelling
    // keeps its own bucket.
    let other: IpAddr = "fe80::1".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}

#[test]
fn facade_compatible_and_plain_ipv4_share_one_bucket() {
    // `::cb00:7107` is the deprecated IPv4-compatible spelling of `203.0.113.7`:
    // alternating spellings must not double the per-IP budget.
    let plain = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let embedded: IpAddr = "::cb00:7107".parse().unwrap();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let now = Instant::now();
    assert_eq!(
        limiter.check_and_charge(plain, 10, now),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        limiter.check_and_charge(embedded, 1, now),
        RateLimitDecision::RejectedPerIp
    );
    assert_eq!(limiter.ip_bytes(plain), 11);
    assert_eq!(limiter.ip_bytes(embedded), 11);
    assert_eq!(limiter.ip_rejected_bytes(plain), 1);
    assert_eq!(limiter.ip_rejected_bytes(embedded), 1);
    // A neighbouring address that merely resembles the spelling
    // keeps its own bucket.
    let other: IpAddr = "::1".parse().unwrap();
    assert_eq!(
        limiter.check_and_charge(other, 10, now),
        RateLimitDecision::Allowed
    );
}
