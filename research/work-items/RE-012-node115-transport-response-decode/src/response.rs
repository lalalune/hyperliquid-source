//! Gossip response with the ownership shown by its #115 destructor 0x26b1000.
//! Tag 3 frees a vector of two-Arc rows (0x2325ab0). Tag 4 frees 24-byte peer
//! rows or, when the capacity word is the niche, a tree (0x2470e10).
use crate::scalar::SliceReader;
use crate::{DecoderImpl, Message};
use bincode_fork::de::{BlockWire, ClientBlocksErrorWire, GossipResponse as Wire};
use bincode_fork::{DecodeError, peers::PeerSet, standard};
use net_utils::gossip::{ClientBlocksError, GossipStatus, Hardfork};
use node115_attachment_reader::Attachment;
use std::sync::Arc;

pub type Client = (Arc<BlockWire>, Arc<Vec<Attachment>>);

#[derive(Debug, PartialEq, Eq)]
pub enum GossipResponse {
    ClientBlocks(Result<Vec<Client>, ClientBlocksError>),
    Peers(PeerSet),
    Status(Option<GossipStatus>),
}

fn client_error(error: ClientBlocksErrorWire) -> ClientBlocksError {
    match error {
        ClientBlocksErrorWire::Unit(0) => ClientBlocksError::PeerOnlyRequest,
        ClientBlocksErrorWire::Unit(2) => ClientBlocksError::RangeTooLarge,
        ClientBlocksErrorWire::Unit(3) => ClientBlocksError::RateLimited,
        ClientBlocksErrorWire::Unit(_) => ClientBlocksError::NoClientBlocks,
        ClientBlocksErrorWire::Pair { index: 1, fields: [start_round, end_round] } => {
            ClientBlocksError::InvalidRange { start_round, end_round }
        }
        ClientBlocksErrorWire::Pair { index: 5, fields: [start_round, first_parent_round] } => {
            ClientBlocksError::RoundTooSmall { start_round, first_parent_round }
        }
        ClientBlocksErrorWire::Pair { fields: [end_round, max_round], .. } => {
            ClientBlocksError::RoundTooLarge { end_round, max_round }
        }
    }
}

impl Message for GossipResponse {
    /// Runs the fork's decoder on the rest of the slice with the same charge.
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError> {
        let config = match decoder.config.limit {
            Some(limit) => standard().with_limit_bytes(limit as u64),
            None => standard(),
        };
        let mut inner = bincode_fork::DecoderImpl::with_initial_bytes_read(
            bincode_fork::SliceReader::new(decoder.reader.slice),
            config,
            decoder.bytes_read as u64,
        );
        let value = Wire::decode_with_calendar(&mut inner, node_date);
        decoder.reader.slice = inner.reader().remaining();
        decoder.bytes_read = inner.bytes_read() as usize;
        Ok(match value? {
            Wire::ClientBlocks(Ok(rows)) => Self::ClientBlocks(Ok(rows
                .into_iter()
                .map(|row| (Arc::new(row.block), Arc::new(row.attachments)))
                .collect())),
            Wire::ClientBlocks(Err(error)) => Self::ClientBlocks(Err(client_error(error))),
            Wire::Addresses(peers) => Self::Peers(peers),
            Wire::Status(status) => Self::Status(status.map(|s| GossipStatus {
                hardfork_height: s.fields[0],
                latest_height: s.fields[1],
                hardfork: Hardfork { version: s.fields[2], round: s.fields[3] },
                latest_consensus_round: s.round,
            })),
        })
    }
}

/// The calendar is outside this packet. Any total function serves here.
pub fn node_date(days: i32) -> u32 {
    days as u32
}
