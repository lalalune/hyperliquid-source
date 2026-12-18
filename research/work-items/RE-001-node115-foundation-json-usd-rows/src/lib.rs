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

#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub enum Never {}

#[derive(Deserialize)]
pub struct Signed {
    vks: small_map::SmallMap<[u8; 32], [u64; 9]>,
    hvs: small_map::SmallMap<Never, [u64; 9]>,
}

#[derive(Deserialize)]
pub struct Hashes {
    vks: small_map::SmallMap<[u8; 32], ()>,
    hvs: small_map::SmallMap<Address, ()>,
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
#[derive(Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct UserAndUsd {
    user: Address,
    usd: u64,
}
#[derive(Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct DestinationAndUsd {
    destination: Address,
    usd: u64,
}
users!(s,DestinationAndUsd,Signed;h,UserAndUsd,Hashes);
