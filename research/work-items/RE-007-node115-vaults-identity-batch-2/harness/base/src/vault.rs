//! Types crossing the deposit boundary. `Vault`'s field offsets are read off
//! the constructor; names are inferred.
use crate::{err::L1Err, User};
use chrono::NaiveDateTime;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
};

/// Two-form map: a sorted deque, or a B-tree.
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

/// Tag at vault +0x00. The second variant is only known to carry no drop glue;
/// the third owns the child set freed at `0x44e0c38`.
pub enum Relationship {
    Normal,
    Tagged,
    Parent(BTreeSet<User>),
}

/// 48-byte follower record; not read here.
pub struct FollowerState {
    pub unread: [u64; 6],
}

/// 0xb8-byte vault. rustc 1.95.0 places these fields, in this order, at
/// +0x20, +0x38, +0x80, +0x8c, +0xa0, +0x50, +0x70, +0x78, +0x00, +0xb4..+0xb8.
pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: NaiveDateTime,
    pub vault_address: User,
    pub leader: User,
    pub followers: Map<User, FollowerState>,
    pub leader_commission: f64,
    pub lockup_secs: f64,
    pub relationship: Relationship,
    pub flag_b4: bool,
    pub flag_b5: bool,
    pub flag_b6: bool,
    pub flag_b7: bool,
}

/// Placeholder for the 0xb0-byte value returned by the deposit core and
/// dropped by the constructor. Only its size, its drop glue call and the 25
/// niche values below the error niche (`0x8000000000000019`) are established.
pub enum DepositOutput {
    N0(String),
    N1(String),
    N2(String),
    N3(String),
    N4(String),
    N5(String),
    N6(String),
    N7(String),
    N8(String),
    N9(String),
    N10(String),
    N11(String),
    N12(String),
    N13(String),
    N14(String),
    N15(String),
    N16(String),
    N17(String),
    N18(String),
    N19(String),
    N20(String),
    Large {
        strings: [String; 5],
        rest: [u64; 7],
    },
    N22(String, String),
    N23(String, String),
    N24(String, String),
}

/// Pass-through argument; its type is unknown.
pub struct Context(pub u64);

/// Stub for `0x44ae810`: only the call signature is modelled, and the body is
/// not compared.
#[inline(never)]
pub fn deposit(
    vault: &mut Vault,
    user: &User,
    usd: u64,
    time: &NaiveDateTime,
    is_creation: bool,
    context: &Context,
) -> Result<DepositOutput, L1Err> {
    if black_box(false) {
        panic!();
    }
    black_box((vault, user, usd, time, is_creation, context));
    black_box(Err(L1Err::V7))
}

/// Text limit shared with other actions; an oversized text reports `0x158`.
pub fn bounded_text(text: String, max_len: usize) -> Result<String, L1Err> {
    if text.len() <= max_len {
        Ok(text)
    } else {
        Err(L1Err::TextTooLong)
    }
}
