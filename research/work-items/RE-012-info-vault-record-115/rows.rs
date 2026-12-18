// SPDX-License-Identifier: MIT
//! Static #115 vault summary layout probe. Equity is an unresolved Rust call.
use std::collections::BTreeSet;

#[derive(Clone)]
pub enum Relationship {
    Normal,
    Child,
    Parent { children: BTreeSet<[u8; 20]> },
}
#[cfg(not(utc))]
type Created = chrono::NaiveDateTime;
#[cfg(utc)]
type Created = chrono::DateTime<chrono::Utc>;
#[repr(C)]
pub struct Source {
    relationship: Relationship,
    name: String,
    opaque: [u64; 9],
    created: Created,
    address: [u8; 20],
    leader: [u8; 20],
    closed: bool,
}
pub struct Reply {
    pub name: String,
    pub address: [u8; 20],
    pub leader: [u8; 20],
    pub tvl: f64,
    pub closed: bool,
    pub relationship: Relationship,
    pub time: u64,
}

#[repr(C)]
pub struct Context([usize; 3]);
extern "Rust" {
    fn vault_equity(s: &Source, c: &Context) -> i64;
}

// SAFETY: the caller must supply the original equity implementation and
// valid full input objects. The static probe intentionally leaves it unlinked.
#[no_mangle]
pub unsafe fn summary(s: &Source, c: &Context) -> Reply {
    let closed = s.closed;
    Reply {
        name: s.name.clone(),
        address: s.address,
        leader: s.leader,
        tvl: unsafe { vault_equity(s, c) } as f64 / 1e6,
        closed,
        relationship: s.relationship.clone(),
        #[cfg(not(utc))]
        time: s.created.and_utc().timestamp_millis().max(0) as u64,
        #[cfg(utc)]
        time: s.created.timestamp_millis().max(0) as u64,
    }
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Source>() == 184 && size_of::<Reply>() == 120);
    assert!(offset_of!(Source, name) == 32 && offset_of!(Source, created) == 128);
    assert!(
        offset_of!(Source, address) == 140
            && offset_of!(Source, leader) == 160
            && offset_of!(Source, closed) == 180
    );
    assert!(offset_of!(Reply, relationship) == 0 && offset_of!(Reply, name) == 32);
    assert!(offset_of!(Reply, tvl) == 56 && offset_of!(Reply, time) == 64);
    assert!(
        offset_of!(Reply, address) == 72
            && offset_of!(Reply, leader) == 92
            && offset_of!(Reply, closed) == 112
    );
};
