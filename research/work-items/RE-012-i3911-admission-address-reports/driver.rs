//! Direct calls to the existing admission implementations. No network I/O.
use net_utils::rate_limiter::{ExcessObserver, RateBuckets};
use net_utils::tcp::admission::ConsensusRpcAdmission;
use node115_base::time::NaiveDateTime;
use std::cell::Cell;
use std::io::{self, BufRead};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::rc::Rc;

struct Observer;

impl ExcessObserver<IpAddr> for Observer {
    fn exceeded(&mut self, start: NaiveDateTime, key: IpAddr) {
        println!("ip\t{start:?}\t{key}");
    }
}

struct Stream(Rc<Cell<bool>>);

impl Drop for Stream {
    fn drop(&mut self) {
        assert!(!self.0.replace(true));
    }
}

fn main() {
    let mut buckets = RateBuckets::new(
        "admission".into(),
        NonZeroU64::new(60).unwrap(),
        |_| false,
        None,
        None::<u64>,
        Some(Observer),
    );
    let pool = ConsensusRpcAdmission::default();
    let mut held = Vec::new();
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        match fields.as_slice() {
            ["charge", millis, key, n, limit, decision] => {
                let key: IpAddr = key.parse().unwrap();
                let rejected = buckets.exceeds(
                    key,
                    n.parse().unwrap(),
                    limit.parse().unwrap(),
                    millis.parse().unwrap(),
                );
                assert!(matches!(*decision, "accepted" | "rejected"));
                assert_eq!(rejected, *decision == "rejected", "{row}");
            }
            ["clear"] => held.clear(),
            [op @ ("hold" | "reject"), addr] => {
                let peer: SocketAddr = addr.parse().unwrap();
                let dropped = Rc::new(Cell::new(false));
                let mut reported = false;
                let answer = pool.admit(peer, Stream(Rc::clone(&dropped)), |label, actual| {
                    assert!(!dropped.get());
                    assert_eq!(actual, peer);
                    reported = true;
                    println!("socket\t{label}\t{actual}");
                });
                assert_eq!(answer.is_none(), *op == "reject", "{row}");
                assert_eq!(reported, answer.is_none());
                assert_eq!(dropped.get(), reported);
                if let Some(pair) = answer {
                    held.push(pair);
                }
            }
            _ => panic!("bad test record"),
        }
    }
}
