//! Offline JSON-line encoding for the node #115 child peer snapshot.
use serde::{Serialize, Serializer};
use std::{collections::HashSet, fmt, net::Ipv4Addr};

/// One row in traversal order; bit zero of the observed status byte selects the wire boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildPeerStatus {
    pub address: Ipv4Addr,
    pub verified_flags: u8,
    pub connection_count: u64,
}

impl Serialize for ChildPeerStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        enum Key {
            Ip(Ipv4Addr),
        }

        #[derive(Serialize)]
        struct Value {
            verified: bool,
            connection_count: u64,
        }

        let value = Value {
            verified: self.verified_flags & 1 != 0,
            connection_count: self.connection_count,
        };
        (Key::Ip(self.address), value).serialize(serializer)
    }
}

/// The first repeated IPv4 key in the supplied snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateChildPeerAddress(pub Ipv4Addr);

impl fmt::Display for DuplicateChildPeerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "duplicate child peer address {}", self.0)
    }
}

impl std::error::Error for DuplicateChildPeerAddress {}

/// Render a complete record from the caller's formatted first field and ordered snapshot.
/// Return an error if any IPv4 key appears twice.
pub fn child_peers_status_line(
    formatted_time: &str,
    peers: &[ChildPeerStatus],
) -> Result<String, DuplicateChildPeerAddress> {
    let mut addresses = HashSet::with_capacity(peers.len());
    for peer in peers {
        if !addresses.insert(peer.address) {
            return Err(DuplicateChildPeerAddress(peer.address));
        }
    }
    let mut line = serde_json::to_string(&(formatted_time, ("child_peers status", peers)))
        .expect("strings, IPv4 addresses, booleans and unsigned counts serialize to JSON");
    line.push('\n');
    Ok(line)
}
