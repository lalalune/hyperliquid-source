//! Independently authored reconstruction of three node #115 `Clearinghouse`
//! position readers (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Units: `szi` is the signed position size in the asset's integer size
//! units (positive long, negative short). The second reader returns the raw
//! 64-bit position field at `+0x30`, whose unit is not established here.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

/// Two-representation ordered map observed throughout node #115: a ring of
/// sorted pairs, or a B-tree selected by the `i64::MIN` capacity niche.
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub mod position {
    /// Margin mode of one position: tag `0` carries a 32-bit leverage, tag
    /// `1` carries the leverage and a 64-bit isolated amount.
    #[derive(Copy, Clone, PartialEq)]
    pub enum Leverage {
        Cross(u32),
        Isolated(u32, u64),
    }

    /// 64-byte per-asset position record. Only `szi` (`+0x10`) and the field
    /// at `+0x30` are read by this crate.
    #[repr(C)]
    pub struct Position {
        pub leverage: Leverage,
        pub szi: i64,
        pub f18: [u64; 3],
        pub f30: u64,
        pub f38: u64,
    }
}
use position::Position;

/// 120-byte per-user clearinghouse state; only the leading position map is
/// used here.
#[repr(C)]
pub struct UserState {
    pub positions: SmallMap<usize, Position>,
    pub rest: [u64; 11],
}

impl Default for UserState {
    #[inline(never)]
    fn default() -> Self {
        black_box(Self { positions: SmallMap::Large(BTreeMap::new()), rest: [0; 11] })
    }
}

impl UserState {
    #[inline]
    fn position(&self, asset: usize) -> Option<&Position> {
        match &self.positions {
            SmallMap::Small(ring) => position_ring_search(ring, &asset)
                .ok()
                .and_then(|idx| ring.get(idx))
                .map(|(_, v)| v),
            SmallMap::Large(tree) => tree.get(&asset),
        }
    }
}

static EMPTY_USER_STATE: LazyLock<UserState> = LazyLock::new(UserState::default);

/// `Clearinghouse` prefix up to the user-state map at `+0x60`.
#[repr(C)]
pub struct Clearinghouse {
    pub head: [u8; 0x60],
    pub user_states: u64,
}

/// Call boundary: user-state map lookup (node #115 `0x4716be0`).
#[inline(never)]
fn user_state_lookup<'a>(map: &'a u64, user: &[u8; 20]) -> Option<&'a UserState> {
    black_box((map, user));
    black_box(None)
}

/// Sorted ring search over 72-byte `(asset, position)` pairs (node #115
/// `0x455cb20`). Kept out of line; it only reads memory.
#[inline(never)]
fn position_ring_search(ring: &VecDeque<(usize, Position)>, k: &usize) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(k))
}

/// Node #115 `0x44895f0..0x44896ed` and its twin `0x446bcd0..0x446bdcd`
/// (253 B each): the user's signed size in `asset`, zero when the user or
/// the position is absent.
#[inline(never)]
pub fn user_szi(ch: &Clearinghouse, user: &[u8; 20], asset: usize) -> i64 {
    let state = user_state_lookup(&ch.user_states, user).unwrap_or(&EMPTY_USER_STATE);
    state.position(asset).map_or(0, |p| p.szi)
}

/// Node #115 `0x448a370..0x448a475` (261 B): the position field at `+0x30`
/// when the user holds a position record in `asset`.
#[inline(never)]
pub fn user_position_f30(ch: &Clearinghouse, asset: usize, user: &[u8; 20]) -> Option<u64> {
    let state = user_state_lookup(&ch.user_states, user).unwrap_or(&EMPTY_USER_STATE);
    state.position(asset).map(|p| p.f30)
}

fn main() {
    black_box(user_state_lookup as for<'a> fn(&'a u64, &[u8; 20]) -> Option<&'a UserState>);
    black_box(user_szi as fn(&Clearinghouse, &[u8; 20], usize) -> i64);
    black_box(user_position_f30 as fn(&Clearinghouse, usize, &[u8; 20]) -> Option<u64>);
}
