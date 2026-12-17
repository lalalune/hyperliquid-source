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
    validate_addresses(peers)?;
    Ok(render(formatted_time, peers))
}

fn validate_addresses(peers: &[ChildPeerStatus]) -> Result<(), DuplicateChildPeerAddress> {
    let mut addresses = HashSet::with_capacity(peers.len());
    for peer in peers {
        if !addresses.insert(peer.address) {
            return Err(DuplicateChildPeerAddress(peer.address));
        }
    }
    Ok(())
}

fn render(formatted_time: &str, peers: &[ChildPeerStatus]) -> String {
    let mut line = serde_json::to_string(&(formatted_time, ("child_peers status", peers)))
        .expect("strings, IPv4 addresses, booleans and unsigned counts serialize to JSON");
    line.push('\n');
    line
}

/// The last accepted traversal for the offline child-peer line encoder.
#[derive(Default)]
pub struct ChildPeerReportCache(Option<Vec<ChildPeerStatus>>);

impl ChildPeerReportCache {
    /// An absent snapshot differs from an empty one. Compare the complete
    /// flag byte (0x4e56e47) before reducing it to a JSON boolean.
    pub fn line_if_changed(
        &mut self,
        formatted_time: &str,
        peers: Vec<ChildPeerStatus>,
    ) -> Result<Option<String>, DuplicateChildPeerAddress> {
        validate_addresses(&peers)?;
        Ok(report_if_changed(&mut self.0, peers, |rows| {
            render(formatted_time, rows)
        }))
    }
}

/// 0x5a61f23 compares before locking the writer. A normal return from
/// 0x5a6200a commits the snapshot even if the writer dropped the line.
pub(crate) fn report_if_changed<T: Eq, R>(
    cached: &mut Option<T>,
    next: T,
    report: impl FnOnce(&T) -> R,
) -> Option<R> {
    if cached.as_ref() == Some(&next) {
        return None;
    }
    let result = report(&next);
    *cached = Some(next);
    Some(result)
}
