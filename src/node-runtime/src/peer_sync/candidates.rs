//! Outbound NV stream selection in #115 0x5a82670. An attempt consumes
//! one candidate. The caller owns the random stream and the async waits.
use crate::{Chain, GossipConfigInner, NodeError};
use net_utils::{
    AbciStreamGreeting, FramedTcpStream, PeerEntry,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use std::{
    collections::{BTreeMap, VecDeque},
    net::Ipv4Addr,
    time::Duration,
};

/// Snapshot for one search. A retry from the initial list reuses these
/// roots even if a newer override is available to the next search.
/// After success, reuse starts a new search with the same configuration.
/// For a reloadable source, call `from_startup_at` again on reconnect.
#[derive(Debug)]
pub struct NvStreamCandidates {
    roots: Vec<Ipv4Addr>,
    queue: VecDeque<Ipv4Addr>,
    pub(super) chain: Chain,
    pub(super) greeting: TcpGreeting,
    pub(super) try_new_peers: bool,
}

/// A failed attempt can also fail to fetch peers. The two errors have
/// separate paths and neither prevents the next retry.
#[derive(Debug)]
pub struct CandidateFailure {
    pub ip: Ipv4Addr,
    pub error: NodeError,
    pub discovery: Option<Result<usize, NodeError>>,
}

impl CandidateFailure {
    /// 0x5a869dd..0x5a86a77 waits before shuffling the remaining queue.
    pub const RETRY_DELAY: Duration = Duration::from_secs(5);
}

impl NvStreamCandidates {
    #[cfg(unix)]
    pub fn from_startup_at(
        source: &mut crate::gossip_config::GossipStartup,
        now: node115_base::time::NaiveDateTime,
    ) -> Self {
        use crate::gossip_config::GossipStartup;
        let config = match source {
            GossipStartup::Fixed(config) => config,
            GossipStartup::Override(tracker) => {
                tracker.poll_override_at(now);
                tracker.current()
            }
        };
        Self::new(config)
    }

    pub fn new(config: &GossipConfigInner) -> Self {
        Self {
            roots: config.root_ips().collect(),
            queue: config.root_ips().collect(),
            chain: config.chain,
            greeting: TcpGreeting {
                send_abci: false,
                broadcast_group: if config.split_client_blocks {
                    BroadcastGroup::SplitClientBlocks
                } else {
                    BroadcastGroup::Default
                },
                id: TcpId::Live,
            },
            try_new_peers: config.try_new_peers,
        }
    }

    /// Send the live NV greeting and keep the connected stream only after
    /// the matching response. The dialer owns address selection and timeouts.
    /// A framing or I/O error is surfaced after this single exchange.
    pub fn attempt_live(
        &mut self,
        random_word: impl FnMut() -> u64,
        dial: impl FnOnce(Ipv4Addr, Chain) -> Result<FramedTcpStream, NodeError>,
        query_peers: impl FnOnce(Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError>,
    ) -> Option<Result<(Ipv4Addr, FramedTcpStream), CandidateFailure>> {
        self.attempt(
            random_word,
            |ip, chain, greeting| Self::greet_live(dial(ip, chain)?, greeting),
            query_peers,
        )
    }

    /// Exchange the live greeting selected for an NV connection. The
    /// blocking transport adapter uses the deadlines on the supplied socket.
    pub fn greet_live(
        mut stream: FramedTcpStream,
        greeting: TcpGreeting,
    ) -> Result<FramedTcpStream, NodeError> {
        stream
            .send_bincode(greeting)
            .map_err(|e| NodeError::Gossip(e.to_string()))?;
        // 0x5a66b63..0x5a66b70 selects 1,000 when send_abci is false.
        let reply = stream
            .recv_limited_bincode::<AbciStreamGreeting>(1_000)
            .map_err(|e| NodeError::Gossip(e.to_string()))?;
        // The decoder's 0x935bfc and connector's 0x939668 are
        // separate jump tables. Tag 3 retains the live stream.
        match reply {
            AbciStreamGreeting::Kind0 { .. } | AbciStreamGreeting::Kind1 { .. } => {
                Err(NodeError::PeerInconsistentGreeting)
            }
            AbciStreamGreeting::Kind2 => Err(NodeError::PeerNoQuorumL1Hash),
            AbciStreamGreeting::Kind3 => Ok(stream),
            AbciStreamGreeting::Kind4 => Err(NodeError::PeerFull),
            AbciStreamGreeting::Kind5 => Err(NodeError::PeerRateLimit),
        }
    }

    /// Run one ready attempt. The connector supplies a consistent stream or
    /// an error, including PeerInconsistentGreeting on a mismatched reply.
    /// On success hand the stream off. On failure wait RETRY_DELAY before
    /// retrying. None exposes an empty root snapshot without busy-looping.
    pub fn attempt<T>(
        &mut self,
        random_word: impl FnMut() -> u64,
        connect: impl FnOnce(Ipv4Addr, Chain, TcpGreeting) -> Result<T, NodeError>,
        query_peers: impl FnOnce(Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError>,
    ) -> Option<Result<(Ipv4Addr, T), CandidateFailure>> {
        let ip = self.next_ip(random_word)?;
        Some(match connect(ip, self.chain, self.greeting) {
            Ok(stream) => {
                // 0x5a85f29 releases this search's deque. Reconnect builds
                // a fresh queue from roots at 0x5a84f2c before shuffling.
                self.queue = VecDeque::new();
                Ok((ip, stream))
            }
            Err(error) => {
                let discovery = self
                    .try_new_peers
                    .then(|| query_peers(ip).map(|entries| self.add_validators(entries)));
                Err(CandidateFailure {
                    ip,
                    error,
                    discovery,
                })
            }
        })
    }

    pub(super) fn is_exhausted(&self) -> bool {
        self.queue.is_empty()
    }

    pub(super) fn next_ip(&mut self, random_word: impl FnMut() -> u64) -> Option<Ipv4Addr> {
        if self.is_exhausted() {
            self.queue.extend(self.roots.iter().copied());
        }
        shuffle_pop_peer(&mut self.queue, random_word)
    }

    pub(super) fn add_validators(&mut self, entries: Vec<PeerEntry>) -> usize {
        // 0x5acbae0 tests the flag after last-row-wins normalization.
        // Repeats across replies are allowed.
        let peers: BTreeMap<_, _> = entries
            .into_iter()
            .map(|row| (row.ip, row.is_validator))
            .collect();
        let before = self.queue.len();
        self.queue.extend(
            peers
                .into_iter()
                .filter_map(|(ip, flag)| flag.then_some(ip)),
        );
        self.queue.len() - before
    }
}

/// Shuffle the remaining IPv4 deque, then consume the head. Both live
/// (0x5646050 / 0x5a854b2) and catch-up (0x2cad810 / 0x2ad7ac4)
/// do this. The caller decides when to refill and which roots to use.
pub fn shuffle_pop_peer(
    queue: &mut VecDeque<Ipv4Addr>,
    mut random_word: impl FnMut() -> u64,
) -> Option<Ipv4Addr> {
    for i in (1..queue.len()).rev() {
        let j = sample_index(i + 1, &mut random_word);
        queue.swap(i, j);
    }
    queue.pop_front()
}

// 0x5a8a350 calls the word generator until the low product is inside
// the permitted zone. The shuffle always supplies a span of at least two.
fn sample_index(span: usize, word: &mut impl FnMut() -> u64) -> usize {
    let span = span as u64;
    let zone = (span << span.leading_zeros()) - 1;
    loop {
        let product = u128::from(word()) * u128::from(span);
        if product as u64 <= zone {
            return (product >> 64) as usize;
        }
    }
}
