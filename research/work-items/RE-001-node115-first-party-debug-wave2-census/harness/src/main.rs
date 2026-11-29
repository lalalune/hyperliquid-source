#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_snake_case)]
use std::fmt::{self, Display, Formatter};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, PartialEq, Eq)]
pub enum RmpErr { E0(u8, usize), E1(u8), E2(u8), E3(u8), E4(u8), E5(u8), E6(u8), E7(u8), E8(u8) }
#[derive(Debug, PartialEq, Eq)]
pub enum RmpErr32 { E0(u8, usize, usize, usize), E1(u8), E2(u8), E3(u8), E4(u8), E5(u8), E6(u8), E7(u8), E8(u8) }
#[derive(Debug, PartialEq, Eq)]
pub struct JsonErr(pub Box<[usize; 2]>);

#[cold] #[inline(never)]
fn rmp_unk(v: &str, expected: &'static [&'static str]) -> RmpErr {
    let p = black_box((v.as_ptr(), v.len(), expected.as_ptr(), expected.len()));
    RmpErr::E0(p.0 as u8, p.1 ^ (p.2 as usize) ^ p.3)
}
#[cold] #[inline(never)]
fn rmp32_unk(v: &str, expected: &'static [&'static str]) -> RmpErr32 {
    let p = black_box((v.as_ptr(), v.len(), expected.as_ptr(), expected.len()));
    RmpErr32::E0(p.0 as u8, p.1, p.2 as usize, p.3)
}
#[cold] #[inline(never)]
fn json_unk(v: &str, expected: &'static [&'static str]) -> JsonErr {
    let p = black_box((v.as_ptr(), v.len(), expected.as_ptr(), expected.len()));
    JsonErr(Box::new([(p.0 as usize) ^ p.1, (p.2 as usize) ^ p.3]))
}

pub enum VisorKind { HlVisor, PublisherVisor }
impl Display for VisorKind {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::HlVisor => f.pad("hl-visor"),
            Self::PublisherVisor => f.pad("publisher-visor"),
        }
    }
}
pub enum NodeKind { Validator, Gossip }
impl Display for NodeKind {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validator => f.pad("validator"),
            Self::Gossip => f.pad("gossip"),
        }
    }
}
pub enum AbciStep { V0, V1, V2, V3, V4, V5 }
impl Display for AbciStep {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::V0 => f.pad("RecoveredSignerToUser"),
            Self::V1 => f.pad("Commit"),
            Self::V2 => f.pad("DeliverSignedActions"),
            Self::V3 => f.pad("EndBlock"),
            Self::V4 => f.pad("BeginBlock"),
            Self::V5 => f.pad("RespHashCheck"),
        }
    }
}
pub mod m_00 {
    use super::*;
    pub static FIELDS: &[&str] = &["B", "Bid", "A", "Ask"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2, V3 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "B" => Ok(Var::V0), "Bid" => Ok(Var::V1), "A" => Ok(Var::V2), "Ask" => Ok(Var::V3), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "B" => Ok(Var::V0), "Bid" => Ok(Var::V1), "A" => Ok(Var::V2), "Ask" => Ok(Var::V3), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "B" => Ok(Var::V0), "Bid" => Ok(Var::V1), "A" => Ok(Var::V2), "Ask" => Ok(Var::V3), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"B" => Ok(Var::V0), b"Bid" => Ok(Var::V1), b"A" => Ok(Var::V2), b"Ask" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"B" => Ok(Var::V0), b"Bid" => Ok(Var::V1), b"A" => Ok(Var::V2), b"Ask" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"B" => Ok(Var::V0), b"Bid" => Ok(Var::V1), b"A" => Ok(Var::V2), b"Ask" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_01 {
    use super::*;
    pub static FIELDS: &[&str] = &["Evm", "Broadcaster"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "Evm" => Ok(Var::V0), "Broadcaster" => Ok(Var::V1), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "Evm" => Ok(Var::V0), "Broadcaster" => Ok(Var::V1), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "Evm" => Ok(Var::V0), "Broadcaster" => Ok(Var::V1), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"Evm" => Ok(Var::V0), b"Broadcaster" => Ok(Var::V1), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"Evm" => Ok(Var::V0), b"Broadcaster" => Ok(Var::V1), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"Evm" => Ok(Var::V0), b"Broadcaster" => Ok(Var::V1), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_02 {
    use super::*;
    pub static FIELDS: &[&str] = &["Ip"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "Ip" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "Ip" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"Ip" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"Ip" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"Ip" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"Ip" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"Ip" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"Ip" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_03 {
    use super::*;
    pub static FIELDS: &[&str] = &["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2, V3, V4 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "Legacy" => Ok(Var::V0), "Eip2930" => Ok(Var::V1), "Eip1559" => Ok(Var::V2), "Eip4844" => Ok(Var::V3), "Eip7702" => Ok(Var::V4), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "Legacy" => Ok(Var::V0), "Eip2930" => Ok(Var::V1), "Eip1559" => Ok(Var::V2), "Eip4844" => Ok(Var::V3), "Eip7702" => Ok(Var::V4), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "Legacy" => Ok(Var::V0), "Eip2930" => Ok(Var::V1), "Eip1559" => Ok(Var::V2), "Eip4844" => Ok(Var::V3), "Eip7702" => Ok(Var::V4), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"Legacy" => Ok(Var::V0), b"Eip2930" => Ok(Var::V1), b"Eip1559" => Ok(Var::V2), b"Eip4844" => Ok(Var::V3), b"Eip7702" => Ok(Var::V4), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"Legacy" => Ok(Var::V0), b"Eip2930" => Ok(Var::V1), b"Eip1559" => Ok(Var::V2), b"Eip4844" => Ok(Var::V3), b"Eip7702" => Ok(Var::V4), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"Legacy" => Ok(Var::V0), b"Eip2930" => Ok(Var::V1), b"Eip1559" => Ok(Var::V2), b"Eip4844" => Ok(Var::V3), b"Eip7702" => Ok(Var::V4), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_04 {
    use super::*;
    pub static FIELDS: &[&str] = &["NoEvmDb"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "NoEvmDb" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "NoEvmDb" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"NoEvmDb" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"NoEvmDb" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"NoEvmDb" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"NoEvmDb" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"NoEvmDb" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"NoEvmDb" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_05 {
    use super::*;
    pub static FIELDS: &[&str] = &["Ok", "OutOfGas", "Error", "UnexpectedError"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2, V3 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "Ok" => Ok(Var::V0), "OutOfGas" => Ok(Var::V1), "Error" => Ok(Var::V2), "UnexpectedError" => Ok(Var::V3), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "Ok" => Ok(Var::V0), "OutOfGas" => Ok(Var::V1), "Error" => Ok(Var::V2), "UnexpectedError" => Ok(Var::V3), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "Ok" => Ok(Var::V0), "OutOfGas" => Ok(Var::V1), "Error" => Ok(Var::V2), "UnexpectedError" => Ok(Var::V3), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"Ok" => Ok(Var::V0), b"OutOfGas" => Ok(Var::V1), b"Error" => Ok(Var::V2), b"UnexpectedError" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"Ok" => Ok(Var::V0), b"OutOfGas" => Ok(Var::V1), b"Error" => Ok(Var::V2), b"UnexpectedError" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"Ok" => Ok(Var::V0), b"OutOfGas" => Ok(Var::V1), b"Error" => Ok(Var::V2), b"UnexpectedError" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_06 {
    use super::*;
    pub static FIELDS: &[&str] = &["Reth115"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "Reth115" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "Reth115" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"Reth115" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"Reth115" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"Reth115" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"Reth115" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"Reth115" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"Reth115" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_07 {
    use super::*;
    pub static FIELDS: &[&str] = &["Spot", "Mark", "ExternalPerp"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "Spot" => Ok(Var::V0), "Mark" => Ok(Var::V1), "ExternalPerp" => Ok(Var::V2), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "Spot" => Ok(Var::V0), "Mark" => Ok(Var::V1), "ExternalPerp" => Ok(Var::V2), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "Spot" => Ok(Var::V0), "Mark" => Ok(Var::V1), "ExternalPerp" => Ok(Var::V2), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"Spot" => Ok(Var::V0), b"Mark" => Ok(Var::V1), b"ExternalPerp" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"Spot" => Ok(Var::V0), b"Mark" => Ok(Var::V1), b"ExternalPerp" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"Spot" => Ok(Var::V0), b"Mark" => Ok(Var::V1), b"ExternalPerp" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_08 {
    use super::*;
    pub static FIELDS: &[&str] = &["a"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "a" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "a" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"a" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"a" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"a" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"a" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"a" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"a" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_09 {
    use super::*;
    pub static FIELDS: &[&str] = &["action"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "action" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "action" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"action" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"action" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"action" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"action" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"action" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"action" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_10 {
    use super::*;
    pub static FIELDS: &[&str] = &["code"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "code" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "code" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"code" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"code" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"code" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"code" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"code" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"code" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_11 {
    use super::*;
    pub static FIELDS: &[&str] = &["data"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "data" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "data" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"data" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"data" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"data" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"data" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"data" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"data" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_12 {
    use super::*;
    pub static FIELDS: &[&str] = &["g"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "g" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "g" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"g" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"g" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"g" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"g" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"g" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"g" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_13 {
    use super::*;
    pub static FIELDS: &[&str] = &["name"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "name" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "name" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"name" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"name" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"name" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"name" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"name" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"name" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_14 {
    use super::*;
    pub static FIELDS: &[&str] = &["nonce"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "nonce" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "nonce" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"nonce" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"nonce" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"nonce" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"nonce" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"nonce" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"nonce" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_15 {
    use super::*;
    pub static FIELDS: &[&str] = &["normal", "child", "parent"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "normal" => Ok(Var::V0), "child" => Ok(Var::V1), "parent" => Ok(Var::V2), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "normal" => Ok(Var::V0), "child" => Ok(Var::V1), "parent" => Ok(Var::V2), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "normal" => Ok(Var::V0), "child" => Ok(Var::V1), "parent" => Ok(Var::V2), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"normal" => Ok(Var::V0), b"child" => Ok(Var::V1), b"parent" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"normal" => Ok(Var::V0), b"child" => Ok(Var::V1), b"parent" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"normal" => Ok(Var::V0), b"child" => Ok(Var::V1), b"parent" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_16 {
    use super::*;
    pub static FIELDS: &[&str] = &["normal", "noCross", "strictIsolated"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "normal" => Ok(Var::V0), "noCross" => Ok(Var::V1), "strictIsolated" => Ok(Var::V2), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "normal" => Ok(Var::V0), "noCross" => Ok(Var::V1), "strictIsolated" => Ok(Var::V2), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "normal" => Ok(Var::V0), "noCross" => Ok(Var::V1), "strictIsolated" => Ok(Var::V2), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"normal" => Ok(Var::V0), b"noCross" => Ok(Var::V1), b"strictIsolated" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"normal" => Ok(Var::V0), b"noCross" => Ok(Var::V1), b"strictIsolated" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"normal" => Ok(Var::V0), b"noCross" => Ok(Var::V1), b"strictIsolated" => Ok(Var::V2), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_17 {
    use super::*;
    pub static FIELDS: &[&str] = &["splitOutcome", "mergeOutcome", "mergeQuestion", "negateOutcome"];
    #[derive(Copy, Clone)] pub enum Var { V0, V1, V2, V3 }
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<Var, RmpErr> { match v { "splitOutcome" => Ok(Var::V0), "mergeOutcome" => Ok(Var::V1), "mergeQuestion" => Ok(Var::V2), "negateOutcome" => Ok(Var::V3), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_rmp32(v: &str) -> Result<Var, RmpErr32> { match v { "splitOutcome" => Ok(Var::V0), "mergeOutcome" => Ok(Var::V1), "mergeQuestion" => Ok(Var::V2), "negateOutcome" => Ok(Var::V3), _ => Err(rmp32_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<Var, JsonErr> { match v { "splitOutcome" => Ok(Var::V0), "mergeOutcome" => Ok(Var::V1), "mergeQuestion" => Ok(Var::V2), "negateOutcome" => Ok(Var::V3), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<Var, RmpErr> { match v { b"splitOutcome" => Ok(Var::V0), b"mergeOutcome" => Ok(Var::V1), b"mergeQuestion" => Ok(Var::V2), b"negateOutcome" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<Var, RmpErr32> { match v { b"splitOutcome" => Ok(Var::V0), b"mergeOutcome" => Ok(Var::V1), b"mergeQuestion" => Ok(Var::V2), b"negateOutcome" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<Var, JsonErr> { match v { b"splitOutcome" => Ok(Var::V0), b"mergeOutcome" => Ok(Var::V1), b"mergeQuestion" => Ok(Var::V2), b"negateOutcome" => Ok(Var::V3), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_18 {
    use super::*;
    pub static FIELDS: &[&str] = &["time"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "time" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "time" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"time" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"time" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"time" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"time" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"time" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"time" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_19 {
    use super::*;
    pub static FIELDS: &[&str] = &["v"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "v" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "v" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"v" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"v" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"v" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"v" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"v" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"v" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
pub mod m_20 {
    use super::*;
    pub static FIELDS: &[&str] = &["wei"];
    #[inline(never)] pub fn str_rmp(v: &str) -> Result<(), RmpErr> { match v { "wei" => Ok(()), _ => Err(rmp_unk(v, FIELDS)) } }
    #[inline(never)] pub fn str_json(v: &str) -> Result<(), JsonErr> { match v { "wei" => Ok(()), _ => Err(json_unk(v, FIELDS)) } }
    #[inline(never)] pub fn bytes_rmp(v: &[u8]) -> Result<(), RmpErr> { match v { b"wei" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32(v: &[u8]) -> Result<(), RmpErr32> { match v { b"wei" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json(v: &[u8]) -> Result<(), JsonErr> { match v { b"wei" => Ok(()), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
    #[derive(Copy, Clone)] pub enum F1 { V0, V1 }
    #[inline(never)] pub fn bytes_rmp_e(v: &[u8]) -> Result<F1, RmpErr> { match v { b"wei" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_rmp32_e(v: &[u8]) -> Result<F1, RmpErr32> { match v { b"wei" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(rmp32_unk(&s, FIELDS)) } } }
    #[inline(never)] pub fn bytes_json_e(v: &[u8]) -> Result<F1, JsonErr> { match v { b"wei" => Ok(F1::V0), _ => { let s = String::from_utf8_lossy(v); Err(json_unk(&s, FIELDS)) } } }
}
fn main() {
    let _ = black_box(format!("{}{}{}", black_box(VisorKind::HlVisor), black_box(NodeKind::Validator), black_box(AbciStep::V0)));
    let s = black_box("hello");
    let b = black_box(b"hello".as_slice());
    let _ = black_box(m_00::str_rmp(s)); let _ = black_box(m_00::str_rmp32(s)); let _ = black_box(m_00::str_json(s));
    let _ = black_box(m_00::bytes_rmp(b)); let _ = black_box(m_00::bytes_rmp32(b)); let _ = black_box(m_00::bytes_json(b));
    let _ = black_box(m_01::str_rmp(s)); let _ = black_box(m_01::str_rmp32(s)); let _ = black_box(m_01::str_json(s));
    let _ = black_box(m_01::bytes_rmp(b)); let _ = black_box(m_01::bytes_rmp32(b)); let _ = black_box(m_01::bytes_json(b));
    let _ = black_box(m_02::str_rmp(s)); let _ = black_box(m_02::str_json(s));
    let _ = black_box(m_02::bytes_rmp(b)); let _ = black_box(m_02::bytes_rmp32(b)); let _ = black_box(m_02::bytes_json(b));
    let _ = black_box(m_02::bytes_rmp_e(b)); let _ = black_box(m_02::bytes_rmp32_e(b)); let _ = black_box(m_02::bytes_json_e(b));
    let _ = black_box(m_03::str_rmp(s)); let _ = black_box(m_03::str_rmp32(s)); let _ = black_box(m_03::str_json(s));
    let _ = black_box(m_03::bytes_rmp(b)); let _ = black_box(m_03::bytes_rmp32(b)); let _ = black_box(m_03::bytes_json(b));
    let _ = black_box(m_04::str_rmp(s)); let _ = black_box(m_04::str_json(s));
    let _ = black_box(m_04::bytes_rmp(b)); let _ = black_box(m_04::bytes_rmp32(b)); let _ = black_box(m_04::bytes_json(b));
    let _ = black_box(m_04::bytes_rmp_e(b)); let _ = black_box(m_04::bytes_rmp32_e(b)); let _ = black_box(m_04::bytes_json_e(b));
    let _ = black_box(m_05::str_rmp(s)); let _ = black_box(m_05::str_rmp32(s)); let _ = black_box(m_05::str_json(s));
    let _ = black_box(m_05::bytes_rmp(b)); let _ = black_box(m_05::bytes_rmp32(b)); let _ = black_box(m_05::bytes_json(b));
    let _ = black_box(m_06::str_rmp(s)); let _ = black_box(m_06::str_json(s));
    let _ = black_box(m_06::bytes_rmp(b)); let _ = black_box(m_06::bytes_rmp32(b)); let _ = black_box(m_06::bytes_json(b));
    let _ = black_box(m_06::bytes_rmp_e(b)); let _ = black_box(m_06::bytes_rmp32_e(b)); let _ = black_box(m_06::bytes_json_e(b));
    let _ = black_box(m_07::str_rmp(s)); let _ = black_box(m_07::str_rmp32(s)); let _ = black_box(m_07::str_json(s));
    let _ = black_box(m_07::bytes_rmp(b)); let _ = black_box(m_07::bytes_rmp32(b)); let _ = black_box(m_07::bytes_json(b));
    let _ = black_box(m_08::str_rmp(s)); let _ = black_box(m_08::str_json(s));
    let _ = black_box(m_08::bytes_rmp(b)); let _ = black_box(m_08::bytes_rmp32(b)); let _ = black_box(m_08::bytes_json(b));
    let _ = black_box(m_08::bytes_rmp_e(b)); let _ = black_box(m_08::bytes_rmp32_e(b)); let _ = black_box(m_08::bytes_json_e(b));
    let _ = black_box(m_09::str_rmp(s)); let _ = black_box(m_09::str_json(s));
    let _ = black_box(m_09::bytes_rmp(b)); let _ = black_box(m_09::bytes_rmp32(b)); let _ = black_box(m_09::bytes_json(b));
    let _ = black_box(m_09::bytes_rmp_e(b)); let _ = black_box(m_09::bytes_rmp32_e(b)); let _ = black_box(m_09::bytes_json_e(b));
    let _ = black_box(m_10::str_rmp(s)); let _ = black_box(m_10::str_json(s));
    let _ = black_box(m_10::bytes_rmp(b)); let _ = black_box(m_10::bytes_rmp32(b)); let _ = black_box(m_10::bytes_json(b));
    let _ = black_box(m_10::bytes_rmp_e(b)); let _ = black_box(m_10::bytes_rmp32_e(b)); let _ = black_box(m_10::bytes_json_e(b));
    let _ = black_box(m_11::str_rmp(s)); let _ = black_box(m_11::str_json(s));
    let _ = black_box(m_11::bytes_rmp(b)); let _ = black_box(m_11::bytes_rmp32(b)); let _ = black_box(m_11::bytes_json(b));
    let _ = black_box(m_11::bytes_rmp_e(b)); let _ = black_box(m_11::bytes_rmp32_e(b)); let _ = black_box(m_11::bytes_json_e(b));
    let _ = black_box(m_12::str_rmp(s)); let _ = black_box(m_12::str_json(s));
    let _ = black_box(m_12::bytes_rmp(b)); let _ = black_box(m_12::bytes_rmp32(b)); let _ = black_box(m_12::bytes_json(b));
    let _ = black_box(m_12::bytes_rmp_e(b)); let _ = black_box(m_12::bytes_rmp32_e(b)); let _ = black_box(m_12::bytes_json_e(b));
    let _ = black_box(m_13::str_rmp(s)); let _ = black_box(m_13::str_json(s));
    let _ = black_box(m_13::bytes_rmp(b)); let _ = black_box(m_13::bytes_rmp32(b)); let _ = black_box(m_13::bytes_json(b));
    let _ = black_box(m_13::bytes_rmp_e(b)); let _ = black_box(m_13::bytes_rmp32_e(b)); let _ = black_box(m_13::bytes_json_e(b));
    let _ = black_box(m_14::str_rmp(s)); let _ = black_box(m_14::str_json(s));
    let _ = black_box(m_14::bytes_rmp(b)); let _ = black_box(m_14::bytes_rmp32(b)); let _ = black_box(m_14::bytes_json(b));
    let _ = black_box(m_14::bytes_rmp_e(b)); let _ = black_box(m_14::bytes_rmp32_e(b)); let _ = black_box(m_14::bytes_json_e(b));
    let _ = black_box(m_15::str_rmp(s)); let _ = black_box(m_15::str_rmp32(s)); let _ = black_box(m_15::str_json(s));
    let _ = black_box(m_15::bytes_rmp(b)); let _ = black_box(m_15::bytes_rmp32(b)); let _ = black_box(m_15::bytes_json(b));
    let _ = black_box(m_16::str_rmp(s)); let _ = black_box(m_16::str_rmp32(s)); let _ = black_box(m_16::str_json(s));
    let _ = black_box(m_16::bytes_rmp(b)); let _ = black_box(m_16::bytes_rmp32(b)); let _ = black_box(m_16::bytes_json(b));
    let _ = black_box(m_17::str_rmp(s)); let _ = black_box(m_17::str_rmp32(s)); let _ = black_box(m_17::str_json(s));
    let _ = black_box(m_17::bytes_rmp(b)); let _ = black_box(m_17::bytes_rmp32(b)); let _ = black_box(m_17::bytes_json(b));
    let _ = black_box(m_18::str_rmp(s)); let _ = black_box(m_18::str_json(s));
    let _ = black_box(m_18::bytes_rmp(b)); let _ = black_box(m_18::bytes_rmp32(b)); let _ = black_box(m_18::bytes_json(b));
    let _ = black_box(m_18::bytes_rmp_e(b)); let _ = black_box(m_18::bytes_rmp32_e(b)); let _ = black_box(m_18::bytes_json_e(b));
    let _ = black_box(m_19::str_rmp(s)); let _ = black_box(m_19::str_json(s));
    let _ = black_box(m_19::bytes_rmp(b)); let _ = black_box(m_19::bytes_rmp32(b)); let _ = black_box(m_19::bytes_json(b));
    let _ = black_box(m_19::bytes_rmp_e(b)); let _ = black_box(m_19::bytes_rmp32_e(b)); let _ = black_box(m_19::bytes_json_e(b));
    let _ = black_box(m_20::str_rmp(s)); let _ = black_box(m_20::str_json(s));
    let _ = black_box(m_20::bytes_rmp(b)); let _ = black_box(m_20::bytes_rmp32(b)); let _ = black_box(m_20::bytes_json(b));
    let _ = black_box(m_20::bytes_rmp_e(b)); let _ = black_box(m_20::bytes_rmp32_e(b)); let _ = black_box(m_20::bytes_json_e(b));
}
