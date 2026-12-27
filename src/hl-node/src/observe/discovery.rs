//! INFERRED #115 RE-012-peer-ingress. On failure, 0x5a859be (live)
//! and 0x2adac5f (startup) gate a Peers RPC. 0x5a866e9..0x5a8671f
//! and 0x2adba07..0x2adba40 append flagged addresses.
//! One hop, deduplication across replies and the cap are local policy.

use super::{
    Chain, GossipConfigInner, GossipRpcRequest, GossipRpcResponse, NodeError, gossip_error, rpc,
};
use net_utils::PeerEntry;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    thread,
    time::{Duration, Instant},
};

const MAX_NEW: usize = 4;

// INFERRED #115 RE-012-peer-ingress. 0x2ae0100 reaches the dial loop at
// 0x2b69f80. The retry timer at 0x2b6a2c5 shares the RPC's outer deadline.
// Return the first connected socket. No retry after a write or read.
pub(super) fn connect(
    addr: SocketAddrV4,
    bind: Option<Ipv4Addr>,
    deadline: Instant,
    request: &GossipRpcRequest,
) -> io::Result<TcpStream> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match super::dial(addr, bind, left) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                eprintln!("{addr} {request:?} dial failed: {error}");
                let left = deadline.saturating_duration_since(Instant::now());
                thread::sleep(left.min(Duration::from_secs(2)));
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Search {
    queried: BTreeSet<Ipv4Addr>,
    selected: BTreeSet<Ipv4Addr>,
    // INFERRED #115 RE-012-peer-ingress. Only filtered referrals from
    // startup, at most MAX_NEW rows total. No sessions or trust inputs.
    startup: BTreeMap<Ipv4Addr, Vec<PeerEntry>>,
}

impl Search {
    pub(super) fn for_state(
        &mut self,
        config: &GossipConfigInner,
        ip: Ipv4Addr,
        bind: Option<Ipv4Addr>,
    ) -> Result<Vec<PeerEntry>, NodeError> {
        let rows = self.from_root(config, ip, bind)?;
        if !rows.is_empty() {
            self.startup.insert(ip, rows.clone());
        }
        Ok(rows)
    }

    // The live worker starts at the roots again (0x5a84f2c). Only on
    // its failed-greeting edge (0x5a859be) can a root supply candidates.
    // Reuse its filtered reply once, even when the shared budget is full.
    pub(super) fn for_stream(
        &mut self,
        config: &GossipConfigInner,
        ip: Ipv4Addr,
        bind: Option<Ipv4Addr>,
    ) -> Result<Vec<PeerEntry>, NodeError> {
        if let Some(rows) = self.startup.remove(&ip) {
            eprintln!("{ip} Peers: startup referrals queued for live={}", rows.len());
            return Ok(rows);
        }
        self.from_root(config, ip, bind)
    }

    fn from_root(
        &mut self,
        config: &GossipConfigInner,
        ip: Ipv4Addr,
        bind: Option<Ipv4Addr>,
    ) -> Result<Vec<PeerEntry>, NodeError> {
        if self.selected.len() == MAX_NEW
            || !config.root_ips().any(|root| root == ip)
            || !self.queried.insert(ip)
        {
            return Ok(Vec::new());
        }
        let GossipRpcResponse::Peers(peers) = rpc(ip, bind, GossipRpcRequest::Peers)? else {
            return Err(gossip_error("expected Peers"));
        };
        // The wire decoder already applied #115 last-row-wins to each IP.
        let count = peers.len();
        let accepted = self.filter(config, bind, peers);
        eprintln!("{ip} Peers: decoded={count} queued={}", accepted.len());
        Ok(accepted)
    }

    fn filter(
        &mut self,
        config: &GossipConfigInner,
        bind: Option<Ipv4Addr>,
        peers: Vec<PeerEntry>,
    ) -> Vec<PeerEntry> {
        let left = MAX_NEW - self.selected.len();
        // An isolated startup may use a public chain's wire format and
        // local fixtures. Keep every referral in that same network scope.
        let scope = if config.root_ips().all(|root| root.is_loopback()) {
            Chain::Local
        } else {
            config.chain
        };
        peers
            .into_iter()
            .filter(|peer| {
                peer.is_validator
                    && eligible(scope, peer.ip)
                    && Some(peer.ip) != bind
                    && !config.root_ips().any(|ip| ip == peer.ip)
                    && self.selected.insert(peer.ip)
            })
            .take(left)
            .collect()
    }
}

// Never let an untrusted public peer redirect the node into a local,
// shared, documentation, benchmarking, multicast or reserved range.
fn eligible(chain: Chain, ip: Ipv4Addr) -> bool {
    if chain == Chain::Local {
        return ip.is_loopback();
    }
    matches!(chain, Chain::Testnet | Chain::Mainnet)
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18..=19, ..]
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_outer_deadline_ends_the_peers_retry_sleep() {
        let reserved = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, reserved.local_addr().unwrap().port());
        drop(reserved);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(125);
        let error = connect(addr, None, deadline, &GossipRpcRequest::Peers).unwrap_err();
        let elapsed = start.elapsed();
        println!("Peers deadline elapsed={elapsed:?} kind={:?}", error.kind());
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(Instant::now() >= deadline && elapsed < Duration::from_secs(2));
        assert_eq!(
            connect(addr, None, start, &GossipRpcRequest::Status)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn referrals_are_bounded_and_cannot_change_network_scope() {
        for address in [
            "0.2.3.4",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.8.9.10",
            "169.254.169.254",
            "172.31.0.1",
            "192.0.0.8",
            "192.0.2.5",
            "192.88.99.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.1.2",
            "198.51.100.4",
            "203.0.113.1",
            "224.3.2.1",
            "240.0.0.5",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = address.parse().unwrap();
            assert!(!eligible(Chain::Testnet, ip), "{ip}");
            assert!(!eligible(Chain::Mainnet, ip), "{ip}");
            assert_eq!(eligible(Chain::Local, ip), ip.is_loopback());
        }
        assert!(eligible(Chain::Testnet, Ipv4Addr::new(1, 2, 3, 4)));
        let addr = |n| Ipv4Addr::new(127, 0, 0, n);
        let config = GossipConfigInner::default_for_chain(Chain::Local, vec![addr(1)]).unwrap();
        let mut search = Search::default();
        let rows = |n| PeerEntry {
            ip: addr(n),
            is_validator: n != 3,
            value: 0,
        };
        let first = search.filter(&config, Some(addr(2)), (1..=4).map(rows).collect());
        assert_eq!(first, [rows(4)]);
        let second = search.filter(&config, Some(addr(2)), (4..=10).map(rows).collect());
        assert_eq!(second, [rows(5), rows(6), rows(7)]);
        assert!(search.filter(&config, None, vec![rows(11)]).is_empty());
        let public = PeerEntry {
            ip: Ipv4Addr::new(1, 2, 3, 4),
            ..rows(8)
        };
        for chain in [Chain::Testnet, Chain::Mainnet] {
            let local = GossipConfigInner::default_for_chain(chain, vec![addr(1)]).unwrap();
            let net = GossipConfigInner::default_for_chain(chain, vec![Ipv4Addr::new(1, 2, 3, 5)])
                .unwrap();
            for (config, expected) in [(local, rows(8)), (net, public)] {
                let both = vec![rows(8), public];
                assert_eq!(Search::default().filter(&config, None, both), [expected]);
            }
        }
    }
}
