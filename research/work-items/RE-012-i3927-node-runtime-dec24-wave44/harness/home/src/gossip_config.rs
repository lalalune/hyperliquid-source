use base::tracker::FileModTimeTracker;
use parking_lot::{RwLock, RwLockReadGuard};
use std::{collections::BTreeSet, net::Ipv4Addr, ops::Deref};

/// Only the two used fields are described.
#[repr(C)]
pub struct GossipConfig {
    pub n_gossip_peers: Option<usize>,
    pub other: [u64; 3],
    pub reserved: BTreeSet<Ipv4Addr>,
    pub tail: u64,
}

/// A value read from a watched file, or a fixed one. The variant names are ours.
pub enum Source<T> {
    Tracked(RwLock<FileModTimeTracker<T>>),
    Fixed(T),
}

pub enum Guard<'a, T> {
    Tracked(RwLockReadGuard<'a, FileModTimeTracker<T>>),
    Fixed(&'a T),
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        match self {
            Self::Tracked(t) => t.get(),
            Self::Fixed(v) => v,
        }
    }
}

impl GossipConfig {
    #[inline]
    pub fn is_reserved(&self, ip: Ipv4Addr) -> bool {
        self.reserved.contains(&ip)
    }
}

impl<T> Source<T> {
    #[inline]
    pub fn refresh(&self) {
        if let Self::Tracked(t) = self {
            t.write().reload_if_changed();
        }
    }
    #[inline]
    pub fn read(&self) -> Guard<'_, T> {
        match self {
            Self::Tracked(t) => Guard::Tracked(t.read()),
            Self::Fixed(v) => Guard::Fixed(v),
        }
    }
}
