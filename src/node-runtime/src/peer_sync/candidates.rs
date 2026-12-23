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
    time::{Duration, Instant},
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
    // 0x5a64b25 selects 5.0 for send_abci=false before polling the dial.
    const LIVE_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// the matching response. The blocking dialer must bound its own call.
    /// Each dial error or failed exchange retries the same peer within
    /// the original five seconds. A decoded refusal ends the attempt.
    pub fn attempt_live(
        &mut self,
        random_word: impl FnMut() -> u64,
        mut dial: impl FnMut(Ipv4Addr, Chain) -> Result<FramedTcpStream, NodeError>,
        query_peers: impl FnOnce(Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError>,
    ) -> Option<Result<(Ipv4Addr, FramedTcpStream), CandidateFailure>> {
        self.attempt(
            random_word,
            |ip, chain, greeting| Self::connect_live(greeting, |_| dial(ip, chain)),
            query_peers,
        )
    }

    /// The connector 0x5a64aa0 for one peer, for use with
    /// `NvStream::forward_client_blocks`. The dialer gets what is left of the
    /// five seconds.
    pub fn connect_live(
        greeting: TcpGreeting,
        mut dial: impl FnMut(Duration) -> Result<FramedTcpStream, NodeError>,
    ) -> Result<FramedTcpStream, NodeError> {
        let deadline = Instant::now() + Self::LIVE_TIMEOUT;
        let remaining = || deadline.saturating_duration_since(Instant::now());
        loop {
            if let Ok(stream) = dial(remaining()) {
                match Self::greet_until(stream, greeting, deadline) {
                    // Only exchange errors take the stream-drop path
                    // at 0x5a66faa. A decoded reply is definitive.
                    Err(NodeError::Gossip(_)) => {}
                    result => return result,
                }
            }
            // 0x5a66fbe stores 2.0. Pending state 6 shares the
            // dial timer at 0x5a67089. Ready reloads ip and chain
            // at 0x5a67040 without returning to candidate selection.
            std::thread::sleep(remaining().min(Duration::from_secs(2)));
            if remaining().is_zero() {
                return Err(NodeError::PeerTimeout);
            }
        }
    }

    /// One exchange on a supplied stream, without a dialer for retries.
    pub fn greet_live(
        stream: FramedTcpStream,
        greeting: TcpGreeting,
    ) -> Result<FramedTcpStream, NodeError> {
        Self::greet_until(stream, greeting, Instant::now() + Self::LIVE_TIMEOUT)
    }

    fn greet_until(
        mut stream: FramedTcpStream,
        greeting: TcpGreeting,
        deadline: Instant,
    ) -> Result<FramedTcpStream, NodeError> {
        // Pending write and read converge at 0x5a67066. Expiry gives
        // 0x34 at 0x5a67456. Preserve unrelated framing and I/O errors.
        use net_utils::TcpError;
        use std::io::ErrorKind;
        let reply = match stream.exchange_until(greeting, 1_000, deadline) {
            Err(TcpError::Read(e) | TcpError::Write(e))
                if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                    && Instant::now() >= deadline =>
            {
                return Err(NodeError::PeerTimeout);
            }
            Err(e) => return Err(NodeError::Gossip(e.to_string())),
            Ok(reply) => reply,
        };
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
