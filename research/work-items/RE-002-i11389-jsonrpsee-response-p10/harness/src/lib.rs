use jsonrpsee_core::server::{MethodResponse, ResponsePayload};
use jsonrpsee_types::Id;
pub fn resp_u64(id: Id<'static>, v: u64, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_str(id: Id<'static>, v: String, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_vec(id: Id<'static>, v: Vec<String>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_json(id: Id<'static>, v: serde_json::Value, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn grow64(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
pub fn grow24(v: &mut Vec<[u8; 24]>, n: usize) { v.reserve(n) }

pub mod t { #[derive(Clone, serde::Serialize)] pub struct Blk { pub hash: String, pub miner: String, pub number: u64, pub tag: Option<String> }
#[derive(Clone, serde::Serialize)] pub struct Tx { pub from: String, pub to: Option<String>, pub input: String, pub logs: Vec<String> } }
pub mod v { pub fn filler2(x: u64) -> u64 { match x { _ => 1 } } }
pub mod u { pub fn filler(x: u64) -> u64 { match x { _ => 0 } } #[derive(Clone)] pub struct Hx(pub String); impl serde::Serialize for Hx { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&self.0) } } }
pub use t::*; pub use u::*;
pub fn resp_hx(id: Id<'static>, v: Vec<Hx>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_tx(id: Id<'static>, v: Vec<Tx>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_map(id: Id<'static>, v: std::collections::BTreeMap<String, String>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_blk(id: Id<'static>, v: Blk, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_vblk(id: Id<'static>, v: Vec<Blk>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }
pub fn resp_ostr(id: Id<'static>, v: Option<String>, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }

pub mod standin {
    use serde::{Serialize, Serializer};
    #[derive(Clone)] pub struct S<const N: usize> { pub s: String, pub pad: [u64; N] }
    impl<const N: usize> Serialize for S<N> { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { use serde::ser::SerializeStruct; let mut st = s.serialize_struct("X", 6)?; st.serialize_field("a", &self.pad[0])?; st.serialize_field("b", &self.pad[1])?; st.serialize_field("c", &self.pad[2])?; st.serialize_field("d", &self.pad[3])?; st.serialize_field("e", &self.pad[4])?; st.serialize_field("f", &self.pad[5])?; st.serialize_field("g", &self.pad[6])?; st.serialize_field("h", &self.pad[7])?; st.serialize_field("i", &self.pad[8])?; st.serialize_field("j", &self.pad[9])?; st.serialize_field("k", &self.pad[10])?; st.serialize_field("l", &self.pad[11])?; st.serialize_field("m", &self.pad[12])?; st.serialize_field("n", &self.pad[13])?; st.serialize_field("o", &self.pad[14])?; st.serialize_field("p", &self.pad[15])?; st.end() } }
    #[derive(Clone)] pub struct O64<const N: usize> { pub t: Option<u64>, pub pad: [u64; N] }
    impl<const N: usize> Serialize for O64<N> { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { use serde::ser::SerializeStruct; let mut st = s.serialize_struct("X", 6)?; st.serialize_field("a", &self.pad[0])?; st.serialize_field("b", &self.pad[1])?; st.serialize_field("c", &self.pad[2])?; st.serialize_field("d", &self.pad[3])?; st.serialize_field("e", &self.pad[4])?; st.serialize_field("f", &self.pad[5])?; st.serialize_field("g", &self.pad[6])?; st.serialize_field("h", &self.pad[7])?; st.serialize_field("i", &self.pad[8])?; st.serialize_field("j", &self.pad[9])?; st.serialize_field("k", &self.pad[10])?; st.serialize_field("l", &self.pad[11])?; st.serialize_field("m", &self.pad[12])?; st.serialize_field("n", &self.pad[13])?; st.serialize_field("o", &self.pad[14])?; st.serialize_field("p", &self.pad[15])?; st.end() } }
    #[derive(Clone)] pub struct O128<const N: usize> { pub t: Option<u128>, pub pad: [u64; N] }
    impl<const N: usize> Serialize for O128<N> { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { use serde::ser::SerializeStruct; let mut st = s.serialize_struct("X", 6)?; st.serialize_field("a", &self.pad[0])?; st.serialize_field("b", &self.pad[1])?; st.serialize_field("c", &self.pad[2])?; st.serialize_field("d", &self.pad[3])?; st.serialize_field("e", &self.pad[4])?; st.serialize_field("f", &self.pad[5])?; st.serialize_field("g", &self.pad[6])?; st.serialize_field("h", &self.pad[7])?; st.serialize_field("i", &self.pad[8])?; st.serialize_field("j", &self.pad[9])?; st.serialize_field("k", &self.pad[10])?; st.serialize_field("l", &self.pad[11])?; st.serialize_field("m", &self.pad[12])?; st.serialize_field("n", &self.pad[13])?; st.serialize_field("o", &self.pad[14])?; st.serialize_field("p", &self.pad[15])?; st.end() } }
}
pub mod r {
    use super::*;
    use crate::standin::*;
    macro_rules! resp { ($($f:ident: $t:ty),*) => { $(pub fn $f(id: Id<'static>, v: $t, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) })* } }
    resp!(r_bool: bool, r_u64: alloy_primitives::U64, r_u256: alloy_primitives::U256, r_ou256: Option<alloy_primitives::U256>, r_bytes: alloy_primitives::Bytes,
          r_s13: S<13>, r_s14: S<14>, r_s12: S<12>, r_vs13: Vec<S<13>>, r_vs14: Vec<S<14>>, r_vs12: Vec<S<12>>, r_vo64: Vec<O64<118>>, r_o64: Option<O64<118>>, r_o128a: Option<O128<66>>, r_o128b: Option<O128<68>>, r_vo128a: Option<Vec<O128<66>>>, r_vo128b: Option<Vec<O128<68>>>);
}

pub mod pp {
    use jsonrpsee_types::Params;
    pub fn p1(s: &str) -> usize { let p = Params::new(Some(s)); let a: Result<(u64, String, Vec<u64>), _> = p.parse(); let b: Result<Vec<String>, _> = p.parse(); let c: Result<std::collections::BTreeMap<String, u64>, _> = p.parse(); a.is_ok() as usize + b.is_ok() as usize + c.is_ok() as usize }
    pub fn p2(s: &str) -> usize { let p = Params::new(Some(s)); let mut q = p.sequence(); let a: Result<u64, _> = q.next(); let b: Result<String, _> = q.next(); let c: Result<Option<Vec<u64>>, _> = q.optional_next(); let d: Result<bool, _> = q.next(); a.is_ok() as usize + b.is_ok() as usize + c.is_ok() as usize + d.is_ok() as usize }
    pub fn p3(s: &str) -> usize { let p = Params::new(Some(s)); let mut q = p.sequence(); let a: Result<(u64, u64), _> = q.next(); let b: Result<Vec<String>, _> = q.next(); let c: Result<Option<String>, _> = q.optional_next(); a.is_ok() as usize + b.is_ok() as usize + c.is_ok() as usize }
}

pub mod pq {
    use jsonrpsee_types::{Id, SubscriptionId, TwoPointZero};
    use serde::Deserialize;
    pub fn q(s: &str, b: &[u8], v: &serde_json::Value) -> usize {
        let a = serde_json::from_str::<Id>(s).is_ok() as usize + serde_json::from_slice::<Id>(b).is_ok() as usize
            + Id::deserialize(v).is_ok() as usize;
        let c = serde_json::from_str::<SubscriptionId>(s).is_ok() as usize + serde_json::from_slice::<SubscriptionId>(b).is_ok() as usize + SubscriptionId::deserialize(v).is_ok() as usize;
        let d = serde_json::from_str::<TwoPointZero>(s).is_ok() as usize + serde_json::from_slice::<TwoPointZero>(b).is_ok() as usize + TwoPointZero::deserialize(v).is_ok() as usize;
        a + c + d
    }
}

pub mod pr {
    use jsonrpsee_types::{Id, SubscriptionId};
    use serde::{Deserialize, Serialize};
    use serde::de::value::{StrDeserializer, U64Deserializer, BorrowedStrDeserializer, StringDeserializer};
    type E = serde::de::value::Error;
    pub fn r(s: &str, n: u64) -> usize {
        let a = Id::deserialize(StrDeserializer::<E>::new(s)).is_ok() as usize + Id::deserialize(U64Deserializer::<E>::new(n)).is_ok() as usize
            + Id::deserialize(BorrowedStrDeserializer::<E>::new(s)).is_ok() as usize + Id::deserialize(StringDeserializer::<E>::new(s.to_string())).is_ok() as usize
            + SubscriptionId::deserialize(StrDeserializer::<E>::new(s)).is_ok() as usize + SubscriptionId::deserialize(U64Deserializer::<E>::new(n)).is_ok() as usize
            + SubscriptionId::deserialize(BorrowedStrDeserializer::<E>::new(s)).is_ok() as usize + SubscriptionId::deserialize(StringDeserializer::<E>::new(s.to_string())).is_ok() as usize;
        let id = Id::Number(n); let sid = SubscriptionId::Num(n);
        let b = serde_json::to_string(&id).map(|x| x.len()).unwrap_or(0) + serde_json::to_string_pretty(&id).map(|x| x.len()).unwrap_or(0)
            + serde_json::to_value(&id).is_ok() as usize + serde_json::to_string(&sid).map(|x| x.len()).unwrap_or(0)
            + serde_json::to_string_pretty(&sid).map(|x| x.len()).unwrap_or(0) + serde_json::to_value(&sid).is_ok() as usize
            + id.serialize(serde_json::value::Serializer).is_ok() as usize;
        a + b
    }
}
