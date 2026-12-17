#![forbid(unsafe_code)]
//! Clean-room vaults JSON PrettyFormatter serializers for node #115 (issue #3925).
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

#[inline(never)]
pub fn serialize_raw<S: Serializer>(
    dst: &mut [u8],
    src: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    dst[0] = b'0';
    dst[1] = b'x';
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in src.iter().enumerate() {
        dst[2 + 2 * i] = HEX[(b >> 4) as usize];
        dst[3 + 2 * i] = HEX[(b & 0xf) as usize];
    }
    let s = core::str::from_utf8(dst).unwrap();
    serializer.serialize_str(s)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub [u8; 20]);

impl Serialize for User {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 42];
        serialize_raw(&mut slice, &self.0, serializer)
    }
}

#[derive(Clone, Copy)]
pub struct Hash32(pub [u8; 32]);

impl Serialize for Hash32 {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 66];
        serialize_raw(&mut slice, &self.0, serializer)
    }
}

/// 64-byte sub-account record (`l1/src/sub_account.rs`).
#[derive(Serialize)]
pub struct SubAccount {
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "s")]
    pub sub_account_user: User,
    #[serde(rename = "m")]
    pub master: User,
}

/// 16-byte follower ownership pair (`f` fraction, `b` basis; embedded in `FollowerState` as `"o"`).
#[derive(Serialize)]
pub struct FollowerOwnership {
    pub f: f64,
    pub b: u64,
}

pub struct Time(pub [u32; 3]);
impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}:{}:{}", self.0[0], self.0[1], self.0[2])
    }
}
impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        struct W<'a>(&'a Time);
        impl fmt::Display for W<'_> {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                fmt::Display::fmt(self.0, f)
            }
        }
        let w = W(self);
        s.collect_str(&&w)
    }
}

#[derive(Serialize)]
pub struct Secs(pub f64);

#[derive(Serialize)]
pub struct UserState {
    pub a: u64,
    pub b: u64,
}

#[allow(dead_code)]
#[derive(Serialize)]
pub enum Map<K: Ord + Serialize, V: Serialize> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentData {
    pub child_addresses: BTreeSet<User>,
}

#[allow(dead_code)]
#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent(ParentData),
}

#[allow(dead_code)]
#[derive(Serialize, Clone, Copy)]
pub enum S {
    D,
    U,
}

/// 0xb8-byte `Vault` (`l1/src/vault/mod.rs`).
#[derive(Serialize)]
pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: Time,
    pub vault_user: User,
    pub leader: User,
    pub user_states: Map<User, UserState>,
    pub leader_commission: f64,
    pub is_closed: bool,
    pub lockup_duration: Secs,
    pub allow_deposits: bool,
    pub relationship: VaultRelationship,
    pub always_close_on_withdraw: bool,
    pub s: S,
}

#[derive(Serialize)]
pub struct PinSecs {
    pub x: Secs,
    pub y: Secs,
    pub z: Secs,
}
