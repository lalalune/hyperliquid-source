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
