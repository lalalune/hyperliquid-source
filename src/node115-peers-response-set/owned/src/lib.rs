//! Owned storage for the node #115 Peers response, alongside the indexed decoder.
#![forbid(unsafe_code)]
use node115_gossip_response_composed::{decode_prefix, AddressRecord, Response};
use node115_peers_response_set::{Error, OtherResponse, PEERS_LIMIT, SMALL_SET_MAX};
use std::collections::{BTreeMap, VecDeque};

/// Payload of a peer entry after separating the four key bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerValue {
    pub value: u64,
    pub flag: bool,
}

/// Owned containers built by the selected wrapper. Unlike the indexed view,
/// these retain no wire positions. Rust layout and allocator ABI are private.
#[derive(Debug, PartialEq, Eq)]
pub enum PeerCollection {
    Small(VecDeque<([u8; 4], PeerValue)>),
    Tree(BTreeMap<[u8; 4], PeerValue>),
}

impl From<Vec<AddressRecord>> for PeerCollection {
    fn from(records: Vec<AddressRecord>) -> Self {
        let mut rows: Vec<_> = records
            .into_iter()
            .map(|r| {
                let key = (r.fixed as u32).to_le_bytes();
                (
                    key,
                    PeerValue {
                        value: r.value,
                        flag: r.flag,
                    },
                )
            })
            .collect();
        rows.sort_by_key(|row| row.0);
        // dedup_by removes the later row (its first argument). Exchange
        // complete rows first so the last value and flag survive together.
        rows.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            std::mem::swap(later, earlier);
            true
        });
        if rows.len() <= SMALL_SET_MAX {
            // 0x2dd29cb sets head = 0 and passes min_capacity = 0.
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        } else {
            // 0x2dd2b43 passes the kept prefix as an unadvanced IntoIter.
            Self::Tree(rows.into_iter().collect())
        }
    }
}

/// Decode directly to an owned deque or tree, wire count, charge and trailing
/// byte count. Use the parent crate’s decode_payload when source indices are needed.
pub fn decode_collection(payload: &[u8]) -> Result<(PeerCollection, usize, u64, usize), Error> {
    let out = decode_prefix(payload, Some(PEERS_LIMIT), 0);
    match out.result {
        Ok(Response::Addresses(rows)) => {
            let count = rows.len();
            Ok((
                PeerCollection::from(rows),
                count,
                out.charged,
                out.remaining.len(),
            ))
        }
        Ok(Response::Variant2(_)) => Err(Error::NotPeers(OtherResponse::Variant2)),
        Ok(Response::ClientBlocks(_)) => Err(Error::NotPeers(OtherResponse::ClientBlocks)),
        Ok(Response::ClientBlocksError(_)) => {
            Err(Error::NotPeers(OtherResponse::ClientBlocksError))
        }
        Ok(Response::ResultSuccessBoundary) => {
            Err(Error::NotPeers(OtherResponse::ResultSuccessBoundary))
        }
        Err(e) => Err(Error::Response(e)),
    }
}
