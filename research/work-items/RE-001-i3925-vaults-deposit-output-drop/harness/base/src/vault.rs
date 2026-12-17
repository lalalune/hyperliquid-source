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

/// The 0xb0-byte value returned by the deposit core and dropped by the
/// constructor (drop glue `0x44e1250`). Variant names and the no-drop field
/// types are unknown. The drop arms fix which variants own Strings and where;
/// `V15` needs a 16-byte field with a wide niche (here `Option<u64>`) so that
/// its Strings sit at +0x18/+0x30.
pub enum DepositOutput {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8(String, String),
    V9(String, String),
    V10(String, Vec<(String, u64)>),
    V11(String),
    V12,
    V13,
    V14,
    V15(Option<u64>, String, String),
    V16(String),
    V17(String),
    V18(String),
    V19(String),
    V20(String),
    V21(String, String, String, String, [u64; 10]),
    V22(String),
    V23(String, String),
    V24(String),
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
