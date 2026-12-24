//! Value types of a small module: its codegen unit is merged with the one of the serde_json writers.
use serde::{Serialize, Serializer};
/// Another tagged record: a second user of the struct-variant helpers.
#[derive(Serialize)]
#[allow(dead_code)]
pub enum Tagged { One { a: u64 }, Two { b: u64, c: u64 }, Three { d: u64 }, Zero {} }
pub fn is_default<T: Default + PartialEq>(x: &T) -> bool { *x == T::default() }
#[derive(Serialize, Default, PartialEq)]
pub struct RelU { #[serde(skip_serializing_if = "Vec::is_empty")] pub c: Vec<super::types::N64>, #[serde(skip_serializing_if = "is_default")] pub p: Option<super::types::N64>, #[serde(skip_serializing_if = "is_default")] pub s: Option<super::types::N64> }
#[derive(Serialize)]
pub struct Or2U { #[serde(rename = "R")] pub r: RelU, #[serde(rename = "R")] pub q: RelU }
impl RelU { pub fn is_empty(&self) -> bool { self.c.is_empty() && self.p.is_none() && self.s.is_none() } }
/// What an order was placed as; written by its variant name.
#[derive(Clone, Copy, Default, PartialEq)]
#[repr(u64)]
pub enum Described { #[default] Plain, Tagged(u64), Slice(u64) }
impl Serialize for Described {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self { Self::Plain => s.serialize_str("limit"), Self::Tagged(v) => s.serialize_newtype_variant("D", 1, "tagged", v), Self::Slice(v) => s.serialize_newtype_variant("D", 2, "slice", v) }
    }
}
#[derive(PartialEq)]
pub struct Builder(pub Vec<u64>, pub [u64; 4]);
impl Serialize for Builder { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if self.1[0] == 0 { return Err(serde::ser::Error::custom("no builder")); } self.0.serialize(s) } }
#[derive(Clone, Copy)]
pub enum Taker { Bid, Ask, None }
impl Serialize for Taker { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if matches!(self, Self::None) { return Err(serde::ser::Error::custom("no side")); } s.serialize_str(match self { Self::Bid => "B", _ => "A" }) } }
#[derive(Clone, Copy, PartialEq)]
pub struct Client(pub [u8; 16]);
impl Serialize for Client { #[inline] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { super::types::write_hex(&mut [0u8; 34], &self.0, s) } }
/// The fields of a resting order besides price and size, in the target's memory order.
#[repr(C)]
pub struct OrderRest {
    pub slice: Option<super::types::Units>, pub rel: RelU, pub described: Described, pub builder: Option<Builder>, pub size: super::types::K64, pub time: super::types::Stamp,
    pub reduce_only: bool, pub client: Option<Client>, pub side: Taker,
}
impl Serialize for OrderRest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let n = false as usize
            + if super::types::is_default(&self.time) { 0 } else { 1 }
            + if super::types::is_default(&self.slice) { 0 } else { 1 }
            + if super::types::is_default(&self.reduce_only) { 0 } else { 1 }
            + if is_default(&self.rel) { 0 } else { 1 }
            + if super::types::is_default(&self.described) { 0 } else { 1 }
            + if super::types::is_default(&self.client) { 0 } else { 1 }
            + if super::types::is_default(&self.builder) { 0 } else { 1 } + 1 + 1;
        let mut m = match s.serialize_struct("OrderRest", n) { Ok(v) => v, Err(e) => return Err(e) };
        if !super::types::is_default(&self.time) { match m.serialize_field("t", &self.time) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("t") { Ok(v) => v, Err(e) => return Err(e) }; }
        if !super::types::is_default(&self.slice) { match m.serialize_field("S", &self.slice) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("S") { Ok(v) => v, Err(e) => return Err(e) }; }
        if !super::types::is_default(&self.reduce_only) { match m.serialize_field("r", &self.reduce_only) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("r") { Ok(v) => v, Err(e) => return Err(e) }; }
        if !is_default(&self.rel) { match m.serialize_field("R", &self.rel) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("R") { Ok(v) => v, Err(e) => return Err(e) }; }
        if !super::types::is_default(&self.described) { match m.serialize_field("d", &self.described) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("d") { Ok(v) => v, Err(e) => return Err(e) }; }
        if !super::types::is_default(&self.client) { match m.serialize_field("c", &self.client) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("c") { Ok(v) => v, Err(e) => return Err(e) }; }
        if !super::types::is_default(&self.builder) { match m.serialize_field("b", &self.builder) { Ok(v) => v, Err(e) => return Err(e) }; } else { match m.skip_field("b") { Ok(v) => v, Err(e) => return Err(e) }; }
        match m.serialize_field("s", &self.side) { Ok(v) => v, Err(e) => return Err(e) };
        match m.serialize_field("l", &self.size) { Ok(v) => v, Err(e) => return Err(e) };
        m.end()
    }
}
#[derive(Serialize)]
pub struct Said { #[serde(rename = "d")] pub x: Described, #[serde(rename = "d")] pub y: Described }
/// An open order as the public info interface lists it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenOrder {
    pub coin: super::types::NameC, pub side: super::types::BookSide, pub limit_px: super::types::Amount, pub sz: super::types::Amount, pub oid: super::types::N64, pub timestamp: super::types::Millis,
    pub trigger_condition: String, pub is_trigger: bool, pub trigger_px: super::types::Amount, pub children: Vec<OpenOrder>, pub is_position_tpsl: bool,
    pub reduce_only: bool, pub order_type: String, pub orig_sz: super::types::Amount, pub tif: Option<super::order::Tif>, pub cloid: Option<Client>,
}
/// Further records with the same field types: they keep the field writers separate functions.
#[derive(Serialize)]
pub struct OpenA { pub timestamp: super::types::Millis, pub a: Option<super::order::Tif>, pub b: super::types::N64, pub c: bool, pub cloid: Option<Client> }
#[derive(Serialize)]
pub struct OpenB { pub a: Option<super::order::Tif>, pub b: super::types::N64, pub c: bool, pub cloid: Option<Client>, pub timestamp: super::types::Millis, pub d: super::types::Amount, pub e: String }
#[derive(Serialize)]
pub struct OpenC { pub a: Option<super::order::Tif>, pub t: super::types::N64, pub u: super::types::N64, pub b: Option<super::order::Tif>, pub v: super::types::N64 }
