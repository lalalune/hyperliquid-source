//! RateBuckets against the replay of #115 0x59db3a0 in
//! research/work-items/RE-012-i3911-rate-charge-replay (vectors.tsv).

use net_utils::rate_limiter::{AlertConfig, ExcessObserver, LimitSource, RateBuckets};
use net_utils::tcp::{Direction, TrafficRecorder};
use net_utils::{RateLimitDecision, RateLimiter};
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::rc::Rc;
use std::time::{Duration, Instant};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-i3911-rate-charge-replay/vectors.tsv");
const START: u64 = 1_700_000_040_000;

/// Counts reads of the factor. #115 logs the kept load error once per read.
struct Source(u64, Rc<Cell<u64>>);

impl LimitSource for Source {
    fn multiplier(&self) -> u64 {
        self.1.set(self.1.get() + 1);
        self.0
    }
    fn refresh(&mut self) {}
}

#[derive(Clone, Default)]
struct Events(Rc<RefCell<Vec<(NaiveDateTime, IpAddr)>>>);

impl ExcessObserver<IpAddr> for Events {
    fn exceeded(&mut self, start: NaiveDateTime, ip: IpAddr) {
        self.0.borrow_mut().push((start, ip));
    }
}

fn exemption(column: &str) -> fn(IpAddr) -> bool {
    match column {
        "-" => |_| false,
        "203.0.113.7" => |ip| ip == IpAddr::from([203, 0, 113, 7]),
        "10.0.0.1" => |ip| ip == IpAddr::from([10, 0, 0, 1]),
        other => panic!("exempt column {other}"),
    }
}

fn optional<T: std::str::FromStr>(text: &str) -> Option<T> {
    (text != "-").then(|| text.parse().ok().unwrap())
}

#[test]
fn every_native_charge_row_is_reproduced() {
    let mut state = None;
    let mut rows = 0;
    for line in VECTORS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let [
            script,
            step,
            alert,
            factor,
            load_error,
            observer,
            exempt,
            ip,
            amount,
            limit,
            excess,
            total,
            requests,
            alert_limit,
            multiplier_limit,
            reported,
            logged,
            _entries,
        ] = f[..]
        else {
            panic!("columns: {line}");
        };
        if step == "0" {
            let reads = Rc::new(Cell::new(0));
            let events = Events::default();
            let exempt = exemption(exempt);
            let alert = (alert != "-").then(|| AlertConfig {
                bucket_limit_mult_threshold: f64::from_bits(
                    u64::from_str_radix(alert, 16).unwrap(),
                ),
            });
            let source = optional(factor).map(|factor| Source(factor, reads.clone()));
            let output = (observer == "1").then(|| events.clone());
            let seconds = NonZeroU64::new(60).unwrap();
            let buckets =
                RateBuckets::new("gossip_rpc".into(), seconds, exempt, alert, source, output);
            state = Some((buckets, reads, events));
        }
        let (buckets, reads, events) = state.as_mut().unwrap();
        reads.set(0);
        events.0.borrow_mut().clear();
        let ip: IpAddr = ip.parse().unwrap();
        let (amount, limit) = (amount.parse().unwrap(), limit.parse().unwrap());
        let row = format!("{script}/{step}");
        assert_eq!(
            buckets.exceeds(ip, amount, limit, START + 1),
            excess == "1",
            "{row}"
        );
        let usage = buckets.usage(&ip);
        assert_eq!(usage.map(|u| u.amount), optional(total), "{row}");
        assert_eq!(usage.map(|u| u.requests), optional(requests), "{row}");
        assert_eq!(buckets.alert_limit(&ip), optional(alert_limit), "{row}");
        assert_eq!(
            buckets.multiplier_limit(&ip),
            optional(multiplier_limit),
            "{row}"
        );
        let expected: Vec<_> = (reported != "-")
            .then(|| {
                let (start, ip) = reported.split_once('@').unwrap();
                (
                    from_unix_millis(start.parse().unwrap()).unwrap(),
                    ip.parse::<IpAddr>().unwrap(),
                )
            })
            .into_iter()
            .collect();
        assert_eq!(*events.0.borrow(), expected, "{row}");
        if load_error == "1" {
            assert_eq!(reads.get(), logged.parse::<u64>().unwrap(), "{row}");
        }
        rows += 1;
    }
    assert_eq!(rows, 78);
}

/// The facade and the blocking recorder key on the address as given, like the
/// #115 maps: no IPv6 spelling is folded into its embedded IPv4 address.
#[test]
fn facade_and_traffic_recorder_keep_every_spelling_apart() {
    let spellings: Vec<IpAddr> = VECTORS
        .lines()
        .filter(|line| line.starts_with("spellings\t"))
        .take(11)
        .map(|line| line.split('\t').nth(7).unwrap().parse().unwrap())
        .collect();
    let now = Instant::now();
    let mut limiter = RateLimiter::new(Duration::from_secs(60), 10, u64::MAX, None);
    let mut traffic = TrafficRecorder::new();
    for (index, &ip) in spellings.iter().enumerate() {
        assert_eq!(
            limiter.check_and_charge(ip, 10, now),
            RateLimitDecision::Allowed,
            "{ip}"
        );
        traffic.record(Direction::In, ip, index + 1);
    }
    for (index, &ip) in spellings.iter().enumerate() {
        assert_eq!(
            limiter.check_and_charge(ip, 1, now),
            RateLimitDecision::RejectedPerIp,
            "{ip}"
        );
        assert_eq!(
            (limiter.ip_bytes(ip), limiter.ip_rejected_bytes(ip)),
            (11, 1),
            "{ip}"
        );
        assert_eq!(traffic.in_bytes_by_ip[&ip], index as u64 + 1, "{ip}");
    }
    assert_eq!(traffic.in_bytes_by_ip.len(), 11);
}
