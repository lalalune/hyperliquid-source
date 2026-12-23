//! Writer of the spot token record (TokenInfo) of node #115.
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

impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Time", &self.0)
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
#[inline(never)]
fn fee_field<M: SerializeStruct>(s: &mut M, share: &Decibps) -> Result<(), M::Error> {
    s.serialize_field("deployer_trading_fee_share", share)
}
impl Serialize for TokenInfo {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct("TokenInfo", 12 + self.annotation.is_some() as usize)?;
        z.serialize_field("deployer", &self.deployer)?;
        z.serialize_field("spec", &self.spec)?;
        z.serialize_field("spots", &self.spots)?;
        z.serialize_field("deploy_time", &self.deploy_time)?;
        z.serialize_field("deploy_gas_wei", &self.deploy_gas_wei)?;
        z.serialize_field("deploy_gas_token", &self.deploy_gas_token)?;
        field(&mut z, "evm_contract", &self.evm_contract)?;
        field(&mut z, "full_name", &self.full_name)?;
        field(&mut z, "seeded_usdc", &self.seeded_usdc)?;
        z.serialize_field("non_circulating_users", &self.non_circulating_users)?;
        field(&mut z, "deployer_trading_fee_share", &&self.deployer_trading_fee_share)?;
        field(&mut z, "frozen_users", &self.frozen_users)?;
        if self.annotation.is_some() {
            field(&mut z, "annotation", &self.annotation)?;
        }
        end(z)
    }
}
#[inline(never)]
fn end<M: SerializeStruct>(m: M) -> Result<M::Ok, M::Error> {
    m.end()
}
fn main() {
    use std::hint::black_box as keep;
    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    keep(
        <<Pretty as serde::Serializer>::SerializeMap as serde::ser::SerializeMap>::serialize_key::<
            str,
        > as *const (),
    );
    type Map<'a> = <Pretty<'a> as serde::Serializer>::SerializeMap;
    keep(<Map as serde::ser::SerializeStruct>::serialize_field::<Wei> as *const ());
    keep(<Map as serde::ser::SerializeStruct>::serialize_field::<Token> as *const ());
    keep(fee_field::<Map> as *const ());
    keep(UserSets::serialize::<Pretty> as *const ());
    keep(TokenInfo::serialize::<Pretty> as *const ());
    keep(TokenSpec::serialize::<Pretty> as *const ());
    keep(serde_json::to_vec_pretty::<(String, String)> as *const ());
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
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
/// Two other records with user sets, so the set entry writer has three callers as at 0x2594f30.
#[derive(Serialize)]
pub struct UserSets {
    pub first: BTreeSet<User>,
    pub second: BTreeSet<User>,
}
