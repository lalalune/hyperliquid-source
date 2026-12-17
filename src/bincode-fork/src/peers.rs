//! Address collection returned by #115 0x4de6210.
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Peer {
    pub key: [u8; 4],
    pub value: u64,
    pub flag: bool,
}

const _: () = assert!(size_of::<Peer>() == 24);

/// Logical storage variants. The native enum layout is unresolved.
#[derive(Debug, PartialEq, Eq)]
pub enum PeerSet {
    Small(VecDeque<Peer>),
    Tree(BTreeMap<[u8; 4], (u64, bool)>),
}

impl PeerSet {
    /// Consume wire order, retaining the final payload for each four-byte key.
    pub fn from_wire(mut rows: Vec<Peer>) -> Self {
        rows.sort_by(|a, b| a.key.cmp(&b.key));
        // Vec::dedup_by passes the later row first and removes it on true.
        rows.dedup_by(|later, kept| {
            if later.key != kept.key {
                return false;
            }
            std::mem::swap(later, kept);
            true
        });
        if rows.len() <= 64 {
            let mut small = VecDeque::from(rows);
            small.shrink_to_fit();
            Self::Small(small)
        } else {
            Self::Tree(
                rows.into_iter()
                    .map(|p| (p.key, (p.value, p.flag)))
                    .collect(),
            )
        }
    }
}
