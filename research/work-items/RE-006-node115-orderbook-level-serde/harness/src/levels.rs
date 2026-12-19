//! One book side (`levels`) and its 128-byte price level, with the wire keys
//! f, l, p, q, z and s of node 115. Field types follow the level decoder of
//! RE-008-alt-state-type-decoders; offsets are checked by the rebuild
//! (f 0x00, l 0x10, z 0x20, q 0x30, p 0x50, s 0x70).
use orderbook_level_serde::book::{deque_is_empty, PriorityDequeEntry, PriorityKey};
use orderbook_level_serde::SmallMap;
use serde::Serialize;
use std::collections::VecDeque;

#[derive(Serialize)]
pub struct Levels<K, V> {
    pub levels: SmallMap<K, V>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BookOrderKey(pub usize);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sz(pub u64);
#[derive(Serialize, Clone)]
pub struct LevelSummary {
    pub s: Sz,
    pub n: u64,
}

/// Skip test of the Option fields and of `p`: `p` is compared with a freshly
/// built empty map (the call to the map equality at 0x3d22ce0).
fn is_default<T: Default + PartialEq>(t: &T) -> bool {
    *t == T::default()
}

#[derive(Serialize)]
pub struct Level {
    #[serde(skip_serializing_if = "is_default")]
    pub f: Option<BookOrderKey>,
    #[serde(skip_serializing_if = "is_default")]
    pub l: Option<BookOrderKey>,
    #[serde(skip_serializing_if = "is_default")]
    pub p: SmallMap<PriorityKey, BookOrderKey>,
    #[serde(skip_serializing_if = "deque_is_empty")]
    pub q: VecDeque<PriorityDequeEntry>,
    #[serde(skip_serializing_if = "is_default")]
    pub z: Option<BookOrderKey>,
    pub s: LevelSummary,
    /// Build device, not a claim about the node: a zero-size non-Freeze field
    /// removes `noalias` from `&self`, which reproduces the late reloads of
    /// the Option tags in the pretty JSON writer. The real cause is not known.
    #[serde(skip)]
    pub c: std::cell::Cell<()>,
}
