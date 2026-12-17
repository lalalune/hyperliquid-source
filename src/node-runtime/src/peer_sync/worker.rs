//! #115 0x5a82670, from a configuration snapshot through repeated live sessions.
use super::{
    BootstrapReply, CandidateFailure, ClientBatchError, NvDisconnect, NvExecution, NvForwardIo,
    NvInputError, NvSender, NvStream, NvStreamCandidates, NvStreamError,
};
use crate::{Chain, NodeError, gossip_config::GossipStartup, gossip_rpc::wire::Client};
use net_utils::{PeerEntry, gossip::TcpGreeting};
use std::{net::Ipv4Addr, sync::Mutex, time::Duration};

/// The connector must complete the live greeting before returning a stream.
/// Hand the producer to the reader task without waiting for it to finish.
/// Calling disconnected clears the selection published by connecting.
pub trait NvPeerIo<E>: NvForwardIo<E> {
    type Stream;

    /// 0x5a85420 warns before refilling from the current snapshot.
    /// On a failed handshake this follows discovery and the retry wait.
    fn retrying_from_initial_list(&mut self) {}
    fn random_word(&mut self) -> u64;
    fn connecting(&mut self, ip: Ipv4Addr);
    fn connect(
        &mut self,
        ip: Ipv4Addr,
        chain: Chain,
        greeting: TcpGreeting,
    ) -> impl Future<Output = Result<Self::Stream, NodeError>> + Send;
    fn discover(
        &mut self,
        ip: Ipv4Addr,
    ) -> impl Future<Output = Result<Vec<PeerEntry>, NodeError>> + Send;
    fn start_reader(&mut self, ip: Ipv4Addr, peer: Self::Stream, sender: NvSender);
}

#[derive(Debug, Eq, PartialEq)]
pub enum NvWorkerExit {
    ClientBlockSend,
    /// Reconstruction boundary for a snapshot without roots. At 0x5a85458
    /// the target would refill the same empty queue repeatedly.
    EmptySnapshot,
}

impl NvStream {
    /// Retry a failed greeting within the same snapshot. Once connected,
    /// keep the peer for all bootstrap queries, and refresh the configuration
    /// only after the receiver finishes its reconnect delay.
    pub async fn forward_client_blocks<P, E, Timer: Future<Output = ()>>(
        &mut self,
        source: &mut GossipStartup,
        hardfork: [u64; 2],
        execution: &Mutex<NvExecution<P>>,
        io: &mut impl NvPeerIo<E>,
        mut query: impl AsyncFnMut(Ipv4Addr, u64, u64, Duration) -> Result<BootstrapReply, NodeError>,
        mut verify: impl FnMut(&[Client], u64, &NvExecution<P>) -> Result<(), ClientBatchError<E>>,
        mut sleep: impl FnMut(Duration) -> Timer,
    ) -> Result<NvWorkerExit, NvInputError> {
        loop {
            let mut search = match source {
                GossipStartup::Fixed(config) => NvStreamCandidates::new(config),
                GossipStartup::Override(_) => NvStreamCandidates::from_startup_at(source, io.now()),
            };
            let (ip, peer) = loop {
                if search.is_exhausted() {
                    io.retrying_from_initial_list();
                }
                let Some(ip) = search.next_ip(|| io.random_word()) else {
                    return Ok(NvWorkerExit::EmptySnapshot);
                };
                io.connecting(ip);
                match io.connect(ip, search.chain, search.greeting).await {
                    Ok(peer) => break (ip, peer),
                    Err(error) => io.disconnected(ip, Some(&NvStreamError::Node(error))),
                }
                if search.try_new_peers
                    && let Ok(entries) = io.discover(ip).await
                {
                    search.add_validators(entries);
                }
                sleep(CandidateFailure::RETRY_DELAY).await;
            };
            drop(search);
            let (sender, receiver) = self.start_channel(hardfork);
            io.start_reader(ip, peer, sender);
            match receiver
                .forward(ip, execution, io, &mut query, &mut verify, &mut sleep)
                .await?
            {
                NvDisconnect::Reconnect => continue,
                NvDisconnect::ClientBlockSend => return Ok(NvWorkerExit::ClientBlockSend),
            }
        }
    }
}
