//! Consensus RPC arm of the #115 server poll (0x2afa140).
use crate::ip_semaphore::Pool;
use std::net::SocketAddr;
use tokio::sync::OwnedSemaphorePermit;

/// One inline pool per server. The other listeners share a separate peer count.
pub struct ConsensusRpcAdmission(Pool);

impl Default for ConsensusRpcAdmission {
    fn default() -> Self {
        // 0x2afa206..0x2afa22a constructs the pool at server + 0x110.
        Self(Pool::new(32, 4, "consensus_rpc"))
    }
}

impl ConsensusRpcAdmission {
    /// Transfer the stream and both permits to the connection on success.
    /// On failure report the original address before dropping the stream.
    /// The diagnostic sink is supplied by the caller.
    pub fn admit<S>(
        &self,
        peer: SocketAddr,
        stream: S,
        report: impl FnOnce(&'static str, SocketAddr),
    ) -> Option<(S, (OwnedSemaphorePermit, OwnedSemaphorePermit))> {
        // 0x2afa5ff..0x2afa691 strips the socket port for both address families.
        match self.0.try_acquire_owned(&peer.ip()) {
            Ok(permits) => Some((stream, permits)),
            Err(_) => {
                // 0x2afaaac references 42 bytes at 0x6061c2. The stream
                // destructor follows the report and unlock at 0x2afab27.
                report("Dropping tcp stream over concurrency limit", peer);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn mapped_ipv4_and_plain_ipv4_share_consensus_rpc_per_ip_limit() {
        let admission = ConsensusRpcAdmission::default();
        let v4 = Ipv4Addr::new(192, 0, 2, 7);
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        let mut held = Vec::new();
        for port in 9001..=9004 {
            let peer = SocketAddr::new(IpAddr::V4(v4), port);
            held.push(
                admission
                    .admit(peer, port, |_, _| panic!("unexpected drop within limit"))
                    .expect("within per-IP limit"),
            );
        }

        let mapped_peer = SocketAddr::new(mapped, 9005);
        let mut reported = None;
        let rejected = admission.admit(mapped_peer, 9005u16, |msg, peer| {
            reported = Some((msg, peer));
        });
        assert!(rejected.is_none(), "mapped IPv4 must share the IPv4 bucket");
        assert_eq!(
            reported,
            Some(("Dropping tcp stream over concurrency limit", mapped_peer))
        );

        let distinct_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), 9006);
        assert!(
            admission
                .admit(distinct_v6, 9006u16, |_, _| panic!("distinct IPv6 should pass"))
                .is_some()
        );
    }
}
