#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room layout stand-ins for the hybrid map and generic vote tracker constructor.

use std::collections::{BTreeMap, VecDeque};

pub enum HybridMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for HybridMap<K, V> {
    #[inline]
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

pub enum QuorumState<V> {
    Settled(V),
    Open,
}

pub struct ValueVotes<A: Ord, B: Ord, S> {
    pub primary: HybridMap<A, S>,
    pub secondary: HybridMap<B, S>,
}

pub struct KeyVoteState<V: Ord, A: Ord, B: Ord, S> {
    pub status: QuorumState<V>,
    pub by_value: HybridMap<V, ValueVotes<A, B, S>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuorumThresholds {
    pub soft: f64,
    pub hard: f64,
}

pub struct GenericVoteTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S> {
    pub label: String,
    pub policy: P,
    pub entries: HybridMap<K, KeyVoteState<V, A, B, S>>,
}

impl<P, K: Ord, V: Ord, A: Ord, B: Ord, S> GenericVoteTracker<P, K, V, A, B, S> {
    pub fn new(label: &str, policy: P) -> Self {
        Self {
            entries: HybridMap::default(),
            label: label.to_string(),
            policy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn tracker_layout_and_defaults() {
        let t: GenericVoteTracker<QuorumThresholds, u64, [u8; 32], [u8; 20], [u8; 32], [u8; 65]> =
            GenericVoteTracker::new("at", QuorumThresholds { soft: 0.5, hard: 0.99 });
        assert_eq!(t.label, "at");
        assert_eq!(t.policy.soft, 0.5);
        assert_eq!(t.policy.hard, 0.99);
        assert_eq!(size_of::<HybridMap<u64, u64>>(), 0x20);
        assert_eq!(offset_of!(GenericVoteTracker<QuorumThresholds, u64, [u8; 32], [u8; 20], [u8; 32], [u8; 65]>, label), 0x00);
        assert_eq!(offset_of!(GenericVoteTracker<QuorumThresholds, u64, [u8; 32], [u8; 20], [u8; 32], [u8; 65]>, entries), 0x18);
        assert_eq!(offset_of!(GenericVoteTracker<QuorumThresholds, u64, [u8; 32], [u8; 20], [u8; 32], [u8; 65]>, policy), 0x38);
    }
}
