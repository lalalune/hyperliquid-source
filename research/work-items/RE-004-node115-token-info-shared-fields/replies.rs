//! Writer of the spot token record (TokenInfo) of node #115, with field writers shared by a second record.
//! Adapted from RE-001-node115-token-info-writers-dual/replies.rs (adds Sib).
#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(hex_text::to_hex_raw(&mut text, &self.0, false))
    }
}
macro_rules! newtypes { ($($n:ident($t:ty))*) => { $(#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct $n(pub $t);)* } }
newtypes! { Address(H160) User(Address) Wei(u64) Token(u64) Decibps(u64) }

/// Date and time of day (chrono 0.4.38 NaiveDateTime, written as ISO 8601 text).
pub type InnerTime = chrono::NaiveDateTime;
/// Fields equal to their default are left out of the record.
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Time(pub InnerTime);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenSpec {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}
#[derive(Serialize)]
pub struct Spot {
    pub tokens: [Token; 2],
    pub name: String,
    pub index: u64,
    pub is_canonical: bool,
}
#[derive(Serialize)]
pub struct EvmContract {
    pub address: Address,
    pub evm_extra_wei_decimals: i8,
}
#[derive(Serialize)]
pub struct Annotation {
    #[serde(rename = "l", skip_serializing_if = "is_default")]
    pub last_update_time: Time,
    #[serde(rename = "c", skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(rename = "d", skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(rename = "n", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(rename = "k", skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
}
#[repr(C)]
pub struct TokenInfo {
    pub seeded_usdc: Option<Wei>,
    pub frozen_users: Freeze,
    pub spec: TokenSpec,
    pub spots: Vec<Spot>,
    pub full_name: Option<String>,
    pub annotation: Option<Annotation>,
    pub deploy_gas_wei: Wei,
    pub deploy_gas_token: Token,
    pub non_circulating_users: BTreeSet<User>,
    pub deployer_trading_fee_share: Decibps,
    pub deploy_time: Time,
    pub evm_contract: Option<EvmContract>,
    pub deployer: Option<User>,
}

type Buffer = rmp_serde::Serializer<Vec<u8>>;
fn dynamic(k: &'static str, t: &Time, s: &mut Buffer) -> Result<(), rmp_serde::encode::Error> {
    timed(s, k, &t.0)
}

#[inline(never)]
fn timed<S: serde::Serializer>(
    s: S,
    k: &'static str,
    t: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(k, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        timed(s, "Time", &self.0)
    }
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::ser::SerializeStruct;
#[inline(never)]
fn field<M: SerializeStruct, T: Serialize>(
    s: &mut M,
    k: &'static str,
    v: &T,
) -> Result<(), M::Error> {
    s.serialize_field(k, v)
}
impl Serialize for TokenInfo {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct("TokenInfo", 12 + self.annotation.is_some() as usize)?;
        z.serialize_field("deployer", &self.deployer)?;
        z.serialize_field("spec", &self.spec)?;
        z.serialize_field("spots", &self.spots)?;
        z.serialize_field("deploy_time", &self.deploy_time)?;
        z.serialize_field("deploy_gas_wei", &self.deploy_gas_wei)?;
        field(&mut z, "deploy_gas_token", &self.deploy_gas_token)?;
        field(&mut z, "evm_contract", &self.evm_contract)?;
        field(&mut z, "full_name", &self.full_name)?;
        field(&mut z, "seeded_usdc", &self.seeded_usdc)?;
        field(&mut z, "non_circulating_users", &self.non_circulating_users)?;
        field(
            &mut z,
            "deployer_trading_fee_share",
            &self.deployer_trading_fee_share,
        )?;
        field(&mut z, "frozen_users", &self.frozen_users)?;
        if self.annotation.is_some() {
            field(&mut z, "annotation", &self.annotation)?;
        }
        z.end()
    }
}
fn main() {
    use std::hint::black_box as keep;
    keep(rmp_serde::to_vec_named::<Dynamic> as *const ());
    keep(dynamic as fn(_, _, _) -> _);
    keep(TokenInfo::serialize::<&mut Buffer> as *const ());
    keep(rmp_serde::to_vec_named::<TokenInfo> as *const ());
    keep(TokenSpec::serialize::<&mut Buffer> as *const ());
    keep(rmp_serde::to_vec_named::<Sib> as *const ());
    keep(rmp_serde::to_vec_named::<TokenSpec> as *const ());
}
struct Dynamic(&'static str, Time);
impl Serialize for Dynamic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        timed(s, self.0, &self.1 .0)
    }
}

// The wire projection only exposes the set for tag 1. Keep both non-set
// states valid inputs, as in RE-004-i3908-b11-spendable-freeze-and-collect.
#[repr(u32)]
pub enum Freeze {
    Never,
    Allowed(BTreeSet<User>),
    Revoked,
}
impl Serialize for Freeze {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Allowed(users) => s.serialize_some(users),
            Self::Never | Self::Revoked => s.serialize_none(),
        }
    }
}

const _: () = assert!(std::mem::size_of::<TokenInfo>() == 0x158);

/// Build device: a second record that writes Option<Wei> and BTreeSet<User> fields through the same
/// field() instances, so they take the key as an argument (as #115 0x3d30690 and 0x3d35e90 do).
/// It stands for the other #115 caller of those writers (0x3c13960); its fields are not claimed.
pub struct Sib {
    pub a: Option<Wei>,
    pub b: BTreeSet<User>,
}
impl Serialize for Sib {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct("Sib", 2)?;
        field(&mut z, "a", &self.a)?;
        field(&mut z, "b", &self.b)?;
        z.end()
    }
}
