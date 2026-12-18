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

// Representative layouts. Fields model the visitor ABI, not the full wire contract.
#[derive(Deserialize)]
pub struct Stamp {
    #[serde(alias = "time_referred", default)]
    t: u64,
}
#[derive(Deserialize)]
pub struct Pair {
    wei: u64,
    n: usize,
}
#[derive(Deserialize)]
pub struct Triple {
    a: u64,
    b: u64,
    c: u64,
}
#[derive(Deserialize)]
pub struct Quad {
    ms: [u64; 2],
    nv: u64,
    ne: u64,
}
#[derive(Deserialize)]
pub struct Retired {
    validator: Address,
    last_epoch_round: u64,
}
#[derive(Deserialize)]
pub struct Signature {
    r: [u64; 4],
    s: [u64; 4],
    v: u8,
}
#[derive(Deserialize)]
pub enum Ballot {
    Yes,
    No,
    Abstain,
}
#[derive(Deserialize)]
pub struct Choice {
    choice: Ballot,
    weight: u64,
}
#[derive(Deserialize)]
pub struct Schedule {
    #[serde(default)]
    n: u64,
    t: [u64; 2],
}
#[derive(Deserialize)]
pub struct Scalar {
    a: std::num::NonZeroU64,
    b: u64,
    c: u64,
}

// Emit separate library users of vector growth, as in the Wave 3 probe.
macro_rules! rows {
    ($($v:ident),*) => {$(
        #[allow(non_snake_case)]
        pub mod $v {
            pub type Row = (crate::Address, crate::$v);
            pub fn push(vec: &mut Vec<Row>, row: Row) { vec.push(row) }
            pub fn build(vec: Vec<Row>) -> Option<small_map::SmallMap<crate::Address, crate::$v>> {
                small_map::build(vec)
            }
        }
    )*}
}
pub mod users {
    rows!(Stamp, Pair, Triple, Quad, Retired, Signature, Choice, Schedule, Scalar);
}
