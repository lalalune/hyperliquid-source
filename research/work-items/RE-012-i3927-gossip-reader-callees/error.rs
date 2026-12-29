// SPDX-License-Identifier: MIT
// The seven cases follow src/net-utils/src/gossip.rs. Each round in the
// three parameterized messages passes through another Display invocation.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Round(pub u64);

impl fmt::Display for Round {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub enum ClientBlocksError {
    PeerOnlyRequest,
    InvalidRange {
        start_round: Round,
        end_round: Round,
    },
    RangeTooLarge,
    RateLimited,
    NoClientBlocks,
    RoundTooSmall {
        start_round: Round,
        first_parent_round: Round,
    },
    RoundTooLarge {
        end_round: Round,
        max_round: Round,
    },
}

impl fmt::Display for ClientBlocksError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerOnlyRequest => f.write_str("Peer-only request"),
            Self::InvalidRange {
                start_round,
                end_round,
            } => {
                let (a, b) = (start_round, end_round);
                write!(f, "invalid client block range: {}-{}", a, b)
            }
            Self::RangeTooLarge => f.write_str("too many client blocks requested"),
            Self::RateLimited => f.write_str("rate limited"),
            Self::NoClientBlocks => f.write_str("no client blocks to serve"),
            Self::RoundTooSmall {
                start_round,
                first_parent_round,
            } => {
                let (a, b) = (start_round, first_parent_round);
                write!(f, "client block round too small: {} <= {}", a, b)
            }
            Self::RoundTooLarge {
                end_round,
                max_round,
            } => {
                let (a, b) = (end_round, max_round);
                write!(f, "client block round too large: {} > {}", a, b)
            }
        }
    }
}
