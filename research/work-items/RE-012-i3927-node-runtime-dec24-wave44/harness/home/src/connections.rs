use crate::gossip_config::{GossipConfig, Source};
use base::{buckets::RateBuckets, lock::ProfiledRwLock, tracker::FileModTimeTracker};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

/// Field names are ours.
#[repr(C)]
pub struct Policy {
    pub skip: bool,
    pub other: [u64; 2],
    pub sentries: Arc<ProfiledRwLock<Listed<1>, 26>>,
    pub firewall: Arc<ProfiledRwLock<Listed<2>, 25>>,
}

#[repr(C)]
pub struct Listed<const N: usize> {
    ips: FileModTimeTracker<BTreeSet<Ipv4Addr>>,
    more: [u64; N],
}
impl<const N: usize> Listed<N> {
    fn maybe_update(&mut self) {
        self.ips.reload_if_changed();
    }
    fn is_listed(&self, ip: Ipv4Addr) -> bool {
        std::hint::black_box(N);
        self.ips.get().contains(&ip)
    }
}

#[repr(C)]
pub struct Conns {
    pub map: Arc<RwLock<BTreeMap<Ipv4Addr, [u64; 2]>>>,
    pub limiter: Arc<Mutex<RateBuckets<IpAddr>>>,
    pub config: Arc<Source<GossipConfig>>,
    pub sentry: Option<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    MaxPeers,
    NotSentry,
    TooMany,
}

impl Conns {
    /// Stand-in for 0x4fabf60.
    #[inline(never)]
    fn count_except(&self, skip: &BTreeSet<Ipv4Addr>) -> usize {
        self.map.read().keys().filter(|ip| !skip.contains(ip)).count()
    }

    /// Charges one request to the address if there is no other reason.
    fn charged(&self, ip: &Ipv4Addr, reason: Option<Reason>, charge: bool) -> Option<Reason> {
        if reason.is_some() || !charge {
            return reason;
        }
        if self.limiter.lock().exceeds(IpAddr::V4(*ip), 1, 1) {
            Some(Reason::TooMany)
        } else {
            None
        }
    }

    /// No reason while fewer than `n_gossip_peers` other peers are connected, or for a reserved address.
    fn max_peers(&self, ip: Ipv4Addr) -> Option<Reason> {
        self.config.refresh();
        let limit;
        let config = self.config.read();
        if let Some(n) = config.n_gossip_peers {
            limit = n.clamp(8, 100);
            if limit != n {
                base::note!("n_gossip_peers clipped to {limit}");
            }
        } else {
            limit = 8;
        }
        if self.count_except(&config.reserved) < limit {
            return None;
        }
        if config.is_reserved(ip) {
            None
        } else {
            Some(Reason::MaxPeers)
        }
    }

    pub fn maybe_reject_peer_reason(&self, ip: Ipv4Addr, charge: bool, policy: &Policy) -> Option<Reason> {
        let mut reason = None;
        if !policy.skip {
            policy
                .firewall
                .write("maybe_reject_peer_reason_maybe_update", |l| l.maybe_update());
            let validator = policy
                .firewall
                .read("maybe_reject_peer_reason_is_firewall_validator", |l| l.is_listed(ip));
            if !validator && self.sentry.is_some() {
                policy
                    .sentries
                    .write("maybe_reject_peer_reason_maybe_update", |l| l.maybe_update());
                if !policy
                    .sentries
                    .read("maybe_reject_peer_reason_is_sentry", |l| l.is_listed(ip))
                {
                    reason = Some(Reason::NotSentry);
                }
            }
        }
        let reason = reason.or_else(|| self.max_peers(ip));
        self.charged(&ip, reason, charge)
    }
}
base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
