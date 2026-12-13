//! Node runtime error variants and diagnostic messages observed in node #115
//! `.rodata` (`0x92a930..0x92aae0`).

use core::fmt;

/// Runtime error variants observed in `node/src/node.rs` & `node/src/connections.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeError {
    Gossip(String),
    GossipRpc(String),
    ClientBlockParentRound {
        expected: u64,
        found: u64,
    },
    Consensus(String),
    QueryClientBlocks(String),
    QueryClientBlockRange {
        first: u64,
        last: u64,
    },
    PeerFull,
    PeerTimeout,
    PeerRateLimit,
    PeerNoQuorumL1Hash,
    PeerInconsistentGreeting,
    AbciStateDeserialize(String),
    NvStreamClientBlockSend(String),
    L1HashHeightMismatch {
        expected: u64,
        found: u64,
    },
    L1HashMismatch {
        computed: [u8; 32],
        quorum: [u8; 32],
    },
    AbciDigestMismatch {
        computed: [u8; 32],
        quorum: [u8; 32],
    },
    L1HashNoQuorum,
    EvmKvsRead(String),
    EvmKvsWrite(String),
    MissingConfigFln(String),
    InvalidConfigFln {
        fln: String,
        err: String,
    },
    ThreadJoin,
    Chain,
    Cli(String),
    Config(String),
}

// Both hash printers select the alternate full-width lowercase encoding.
struct Digest<'a>(&'a [u8; 32]);

impl fmt::Display for Digest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gossip(s) => write!(f, "Gossip error: {s}"),
            Self::GossipRpc(s) => write!(f, "Gossip RPC error: {s}"),
            Self::ClientBlockParentRound { found, .. } => {
                write!(f, "Client block invalid parent round: {found}")
            }
            Self::Consensus(s) => write!(f, "Consensus error: {s}"),
            Self::QueryClientBlocks(s) => write!(f, "QueryClientBlocks error: {s}"),
            Self::QueryClientBlockRange { first, last } => {
                write!(f, "Could not query client block range {first}-{last}")
            }
            Self::PeerFull => write!(f, "Peer full"),
            Self::PeerTimeout => write!(f, "Timed out connecting to peer"),
            Self::PeerRateLimit => write!(f, "Rate limited by peer"),
            Self::PeerNoQuorumL1Hash => write!(f, "Peer no quorum l1 hash"),
            Self::PeerInconsistentGreeting => write!(f, "Peer inconsistent greeting"),
            Self::AbciStateDeserialize(s) if s.is_empty() => {
                f.write_str("Abci state not deserializable")
            }
            Self::AbciStateDeserialize(s) => write!(f, "Abci state not deserializable: {s}"),
            Self::NvStreamClientBlockSend(s) if s.is_empty() => {
                f.write_str("Could not send client block")
            }
            Self::NvStreamClientBlockSend(s) => write!(f, "Could not send client block: {s}"),
            Self::L1HashHeightMismatch { expected, found } => {
                write!(
                    f,
                    "L1 hash height mismatch: state={found} quorum={expected}"
                )
            }
            Self::L1HashMismatch { computed, quorum } => write!(
                f,
                "L1 hash mismatch computed=L1Hash({}) quorum=L1Hash({})",
                Digest(computed),
                Digest(quorum)
            ),
            Self::AbciDigestMismatch { computed, quorum } => write!(
                f,
                "Abci digest mismatch computed=AbciDigest({}) quorum=AbciDigest({})",
                Digest(computed),
                Digest(quorum)
            ),
            Self::L1HashNoQuorum => write!(f, "L1 hash no quorum"),
            Self::EvmKvsRead(s) => write!(f, "Evm Kvs read error: {s}"),
            Self::EvmKvsWrite(s) => write!(f, "Evm Kvs write error: {s}"),
            Self::MissingConfigFln(fln) => write!(f, "Missing config file: {fln}"),
            Self::InvalidConfigFln { fln, err } => write!(f, "Invalid config file ({fln}): {err}"),
            Self::ThreadJoin => f.write_str("Thread join error"),
            Self::Chain => f.write_str("Incorrect chain"),
            Self::Cli(s) => write!(f, "failed to parse hl-node args: {s}"),
            Self::Config(s) => write!(f, "config error: {s}"),
        }
    }
}

impl std::error::Error for NodeError {}
