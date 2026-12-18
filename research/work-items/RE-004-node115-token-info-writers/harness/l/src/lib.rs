//! Writer of the spot token record (TokenInfo) of node #115.
#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct H160(pub [u8; 20]);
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
fn is_default<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Default)] pub struct Time(pub InnerTime);

#[derive(Serialize)] #[serde(rename_all = "camelCase")] pub struct TokenSpec { pub name: String, pub sz_decimals: u8, pub wei_decimals: u8 }
#[derive(Serialize)] pub struct Spot { pub tokens: [Token; 2], pub name: String, pub index: u64, pub is_canonical: bool }
#[derive(Serialize)] pub struct EvmContract { pub address: Address, pub evm_extra_wei_decimals: i8 }
#[derive(Serialize)] pub struct Annotation {
    #[serde(rename = "l", skip_serializing_if = "is_default")] pub last_update_time: Time,
    #[serde(rename = "c", skip_serializing_if = "String::is_empty")] pub category: String,
    #[serde(rename = "d", skip_serializing_if = "String::is_empty")] pub description: String,
    #[serde(rename = "n", skip_serializing_if = "Option::is_none")] pub display_name: Option<String>,
    #[serde(rename = "k", skip_serializing_if = "Vec::is_empty")] pub keywords: Vec<String>,
}
#[derive(Serialize)] pub struct TokenInfo {
    pub deployer: Option<User>,
    pub spec: TokenSpec,
    pub spots: Vec<Spot>,
    pub deploy_time: Time,
    pub deploy_gas_wei: Wei,
    pub deploy_gas_token: Token,
    pub evm_contract: Option<EvmContract>,
    pub full_name: Option<String>,
    pub seeded_usdc: Option<Wei>,
    pub non_circulating_users: BTreeSet<User>,
    pub deployer_trading_fee_share: Decibps,
    pub frozen_users: BTreeSet<User>,
    #[serde(skip_serializing_if = "Option::is_none")] pub annotation: Option<Annotation>,
}

#[inline(never)]
pub fn write_all<T: Serialize>(v: &T, w: &mut Vec<u8>) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = std::hint::black_box(v.serialize(&mut s));
    std::hint::black_box(s.into_inner());
    let _ = std::hint::black_box(serde_json::to_writer(w, v));
}
pub fn tokens() -> Vec<TokenInfo> { std::hint::black_box(Vec::new()) }
pub fn exercise_all(_: &[u8]) {
    let mut w = Vec::new();
    for t in tokens() { write_all(&t, &mut w); }
    std::hint::black_box(w);
}
