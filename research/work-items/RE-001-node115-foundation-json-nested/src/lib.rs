#![allow(dead_code)]
use serde::{Deserialize, Deserializer};

#[derive(Ord, PartialOrd, PartialEq, Eq)]
pub struct Address([u8; 20]);
impl<'de> Deserialize<'de> for Address {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let text = text.strip_prefix("0x").unwrap_or(&text);
        if !text.is_ascii() || text.len() != 40 {
            return Err(serde::de::Error::custom("invalid address"));
        }
        let mut bytes = [0; 20];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(Self(bytes))
    }
}

#[derive(Deserialize)]
pub struct EpochDelegation {
    #[serde(rename = "c", alias = "current")]
    current: u64,
    #[serde(rename = "m", alias = "lazy_min")]
    lazy_min: u64,
    #[serde(rename = "e", alias = "lazy_epoch_round")]
    lazy_epoch_round: u64,
}
#[derive(Deserialize)]
pub struct ValidatorState {
    total_delegated: u64,
    delegator_to_epoch_delegation: small_map::SmallMap<Address, EpochDelegation>,
}
#[derive(Deserialize)]
pub struct Votes {
    vks: small_map::SmallMap<Address, chrono::NaiveDateTime>,
    hvs: small_map::SmallMap<NoVoter, chrono::NaiveDateTime>,
}
#[derive(Deserialize)]
#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub enum NoVoter {}
#[derive(Deserialize)]
pub enum Quorum {
    Q(()),
    N,
}
#[derive(Deserialize)]
pub struct KeyState {
    qst: Quorum,
    vts: small_map::SmallMap<(), Votes>,
}
#[derive(Deserialize)]
pub struct Plain {
    map: small_map::SmallMap<u64, [u64; 5]>,
    count: u64,
}
macro_rules! users {
 ($($m:ident,$k:ty,$v:ty);*) => {$(
 pub mod $m {
  use super::*;
  pub type Row = ($k,$v);
  pub fn push(vec:&mut Vec<Row>, row:Row) { vec.push(row) }
  pub fn build(vec:Vec<Row>)->Option<small_map::SmallMap<$k,$v>> {small_map::build(vec)}
 }
 )*}
}
users!(a,Address,Plain;b,Address,KeyState;c,Address,ValidatorState;d,(),Votes);
