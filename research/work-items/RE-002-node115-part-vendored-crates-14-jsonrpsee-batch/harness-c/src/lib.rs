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

pub mod tg {
    use std::collections::BTreeMap;
    #[derive(Clone, serde::Serialize)] #[serde(tag = "type")] pub enum K { A(BTreeMap<String, String>), B { x: u64 } }
    #[derive(Clone, serde::Serialize)] pub struct W { pub id: u64, #[serde(flatten)] pub k: K }
}
pub fn resp_tg(id: Id<'static>, v: tg::W, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) }

pub mod pz {
    pub struct D<const N: usize>(pub u64);
    impl<'de, const N: usize> serde::Deserialize<'de> for D<N> { fn deserialize<De: serde::Deserializer<'de>>(d: De) -> Result<Self, De::Error> { <u64 as serde::Deserialize>::deserialize(d).map(D) } }
    pub fn z(s: &str) -> u64 { let p = jsonrpsee_types::Params::new(Some(s)); let mut q = p.sequence(); q.next::<D<0>>().map(|x| x.0).unwrap_or(0) + q.next::<D<1>>().map(|x| x.0).unwrap_or(0) + q.next::<D<2>>().map(|x| x.0).unwrap_or(0) + q.next::<D<3>>().map(|x| x.0).unwrap_or(0) + q.next::<D<4>>().map(|x| x.0).unwrap_or(0) + q.next::<D<5>>().map(|x| x.0).unwrap_or(0) + q.next::<D<6>>().map(|x| x.0).unwrap_or(0) + q.next::<D<7>>().map(|x| x.0).unwrap_or(0) + q.next::<D<8>>().map(|x| x.0).unwrap_or(0) + q.next::<D<9>>().map(|x| x.0).unwrap_or(0) + q.next::<D<10>>().map(|x| x.0).unwrap_or(0) + q.next::<D<11>>().map(|x| x.0).unwrap_or(0) + q.next::<D<12>>().map(|x| x.0).unwrap_or(0) + q.next::<D<13>>().map(|x| x.0).unwrap_or(0) + q.next::<D<14>>().map(|x| x.0).unwrap_or(0) + q.next::<D<15>>().map(|x| x.0).unwrap_or(0) + q.next::<D<16>>().map(|x| x.0).unwrap_or(0) + q.next::<D<17>>().map(|x| x.0).unwrap_or(0) + q.next::<D<18>>().map(|x| x.0).unwrap_or(0) + q.next::<D<19>>().map(|x| x.0).unwrap_or(0) + q.next::<D<20>>().map(|x| x.0).unwrap_or(0) + q.next::<D<21>>().map(|x| x.0).unwrap_or(0) + q.next::<D<22>>().map(|x| x.0).unwrap_or(0) + q.next::<D<23>>().map(|x| x.0).unwrap_or(0) + q.next::<D<24>>().map(|x| x.0).unwrap_or(0) + q.next::<D<25>>().map(|x| x.0).unwrap_or(0) + q.next::<D<26>>().map(|x| x.0).unwrap_or(0) + q.next::<D<27>>().map(|x| x.0).unwrap_or(0) + q.next::<D<28>>().map(|x| x.0).unwrap_or(0) + q.next::<D<29>>().map(|x| x.0).unwrap_or(0) + q.next::<D<30>>().map(|x| x.0).unwrap_or(0) + q.next::<D<31>>().map(|x| x.0).unwrap_or(0) + q.next::<D<32>>().map(|x| x.0).unwrap_or(0) + q.next::<D<33>>().map(|x| x.0).unwrap_or(0) + q.next::<D<34>>().map(|x| x.0).unwrap_or(0) + q.next::<D<35>>().map(|x| x.0).unwrap_or(0) + q.next::<D<36>>().map(|x| x.0).unwrap_or(0) + q.next::<D<37>>().map(|x| x.0).unwrap_or(0) + q.next::<D<38>>().map(|x| x.0).unwrap_or(0) + q.next::<D<39>>().map(|x| x.0).unwrap_or(0) + q.next::<D<40>>().map(|x| x.0).unwrap_or(0) + q.next::<D<41>>().map(|x| x.0).unwrap_or(0) + q.next::<D<42>>().map(|x| x.0).unwrap_or(0) + q.next::<D<43>>().map(|x| x.0).unwrap_or(0) + q.next::<D<44>>().map(|x| x.0).unwrap_or(0) + q.next::<D<45>>().map(|x| x.0).unwrap_or(0) + q.next::<D<46>>().map(|x| x.0).unwrap_or(0) + q.next::<D<47>>().map(|x| x.0).unwrap_or(0) + q.next::<D<48>>().map(|x| x.0).unwrap_or(0) + q.next::<D<49>>().map(|x| x.0).unwrap_or(0) + q.next::<D<50>>().map(|x| x.0).unwrap_or(0) + q.next::<D<51>>().map(|x| x.0).unwrap_or(0) + q.next::<D<52>>().map(|x| x.0).unwrap_or(0) + q.next::<D<53>>().map(|x| x.0).unwrap_or(0) + q.next::<D<54>>().map(|x| x.0).unwrap_or(0) + q.next::<D<55>>().map(|x| x.0).unwrap_or(0) + q.next::<D<56>>().map(|x| x.0).unwrap_or(0) + q.next::<D<57>>().map(|x| x.0).unwrap_or(0) + q.next::<D<58>>().map(|x| x.0).unwrap_or(0) + q.next::<D<59>>().map(|x| x.0).unwrap_or(0) + q.next::<D<60>>().map(|x| x.0).unwrap_or(0) + q.next::<D<61>>().map(|x| x.0).unwrap_or(0) + q.next::<D<62>>().map(|x| x.0).unwrap_or(0) + q.next::<D<63>>().map(|x| x.0).unwrap_or(0) + q.next::<D<64>>().map(|x| x.0).unwrap_or(0) + q.next::<D<65>>().map(|x| x.0).unwrap_or(0) + q.next::<D<66>>().map(|x| x.0).unwrap_or(0) + q.next::<D<67>>().map(|x| x.0).unwrap_or(0) + q.next::<D<68>>().map(|x| x.0).unwrap_or(0) + q.next::<D<69>>().map(|x| x.0).unwrap_or(0) + q.next::<D<70>>().map(|x| x.0).unwrap_or(0) + q.next::<D<71>>().map(|x| x.0).unwrap_or(0) + q.next::<D<72>>().map(|x| x.0).unwrap_or(0) + q.next::<D<73>>().map(|x| x.0).unwrap_or(0) + q.next::<D<74>>().map(|x| x.0).unwrap_or(0) + q.next::<D<75>>().map(|x| x.0).unwrap_or(0) + q.next::<D<76>>().map(|x| x.0).unwrap_or(0) + q.next::<D<77>>().map(|x| x.0).unwrap_or(0) + q.next::<D<78>>().map(|x| x.0).unwrap_or(0) + q.next::<D<79>>().map(|x| x.0).unwrap_or(0) + q.next::<D<80>>().map(|x| x.0).unwrap_or(0) + q.next::<D<81>>().map(|x| x.0).unwrap_or(0) + q.next::<D<82>>().map(|x| x.0).unwrap_or(0) + q.next::<D<83>>().map(|x| x.0).unwrap_or(0) + q.next::<D<84>>().map(|x| x.0).unwrap_or(0) + q.next::<D<85>>().map(|x| x.0).unwrap_or(0) + q.next::<D<86>>().map(|x| x.0).unwrap_or(0) + q.next::<D<87>>().map(|x| x.0).unwrap_or(0) + q.next::<D<88>>().map(|x| x.0).unwrap_or(0) + q.next::<D<89>>().map(|x| x.0).unwrap_or(0) + q.next::<D<90>>().map(|x| x.0).unwrap_or(0) + q.next::<D<91>>().map(|x| x.0).unwrap_or(0) + q.next::<D<92>>().map(|x| x.0).unwrap_or(0) + q.next::<D<93>>().map(|x| x.0).unwrap_or(0) + q.next::<D<94>>().map(|x| x.0).unwrap_or(0) + q.next::<D<95>>().map(|x| x.0).unwrap_or(0) + q.next::<D<96>>().map(|x| x.0).unwrap_or(0) + q.next::<D<97>>().map(|x| x.0).unwrap_or(0) + q.next::<D<98>>().map(|x| x.0).unwrap_or(0) + q.next::<D<99>>().map(|x| x.0).unwrap_or(0) }
}

pub mod sc {
    use serde::{Serialize, Serializer};
    use serde::ser::SerializeStruct;
    #[derive(Clone)] pub struct OC64<const N: usize> { pub t: Option<u64>, pub c: std::cell::Cell<u64>, pub pad: [u64; N] }
    impl<const N: usize> Serialize for OC64<N> { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { let mut st = s.serialize_struct("X", 2)?; st.serialize_field("a", &self.t)?; st.serialize_field("b", &self.c.get())?; st.serialize_field("c", &self.pad[0])?; st.serialize_field("d", &self.pad[1])?; st.serialize_field("e", &self.pad[2])?; st.serialize_field("f", &self.pad[3])?; st.serialize_field("g", &self.pad[4])?; st.serialize_field("h", &self.pad[5])?; st.serialize_field("i", &self.pad[6])?; st.serialize_field("j", &self.pad[7])?; st.serialize_field("k", &self.pad[8])?; st.serialize_field("l", &self.pad[9])?; st.serialize_field("m", &self.pad[10])?; st.serialize_field("n", &self.pad[11])?; st.serialize_field("o", &self.pad[12])?; st.serialize_field("p", &self.pad[13])?;  st.end() } }
    #[derive(Clone)] pub struct OC128<const N: usize> { pub t: Option<u128>, pub c: std::cell::Cell<u64>, pub pad: [u64; N] }
    impl<const N: usize> Serialize for OC128<N> { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { let mut st = s.serialize_struct("X", 2)?; st.serialize_field("a", &self.t)?; st.serialize_field("b", &self.c.get())?; st.serialize_field("c", &self.pad[0])?; st.serialize_field("d", &self.pad[1])?; st.serialize_field("e", &self.pad[2])?; st.serialize_field("f", &self.pad[3])?; st.serialize_field("g", &self.pad[4])?; st.serialize_field("h", &self.pad[5])?; st.serialize_field("i", &self.pad[6])?; st.serialize_field("j", &self.pad[7])?; st.serialize_field("k", &self.pad[8])?; st.serialize_field("l", &self.pad[9])?; st.serialize_field("m", &self.pad[10])?; st.serialize_field("n", &self.pad[11])?; st.serialize_field("o", &self.pad[12])?; st.serialize_field("p", &self.pad[13])?;  st.end() } }
    #[derive(Clone, serde::Serialize)] pub struct Blk2 { pub hash: String, pub miner: String, pub number: u64, pub tag: Option<String>, pub pad: [u64; 6] }
    use super::*;
    macro_rules! resp { ($($f:ident: $t:ty),*) => { $(pub fn $f(id: Id<'static>, v: $t, max: usize) -> MethodResponse { MethodResponse::response(id, ResponsePayload::success(v), max) })* } }
    resp!(c_o64: Option<OC64<117>>, c_o128: Option<OC128<65>>, c_vo128: Option<Vec<OC128<65>>>, c_blk2: Blk2, c_vo64: Option<Vec<OC64<117>>>, c_vblk2: Vec<Blk2>, c_w128: W128, c_b256: alloy_primitives::B256, c_cba: CBA);
    #[derive(Clone)] pub struct CBA { pub h: std::borrow::Cow<'static, alloy_primitives::B256> }
    impl Serialize for CBA { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { use serde::ser::SerializeMap; let f: fn(&mut Z::SerializeMap, &str, &std::borrow::Cow<'static, alloy_primitives::B256>) -> Result<(), Z::Error> = <Z::SerializeMap as SerializeMap>::serialize_entry::<str, std::borrow::Cow<'static, alloy_primitives::B256>>; let mut m = s.serialize_map(Some(1))?; std::hint::black_box(f)(&mut m, "h", &self.h)?; m.end() } }
    #[derive(Clone)] pub struct W128 { pub v: Vec<OC128<65>> }
    impl Serialize for W128 { fn serialize<'q, Z: Serializer>(&'q self, s: Z) -> Result<Z::Ok, Z::Error> { let f: fn(Z, &'q Vec<OC128<65>>) -> Result<Z::Ok, Z::Error> = <Z as Serializer>::collect_seq::<&'q Vec<OC128<65>>>; std::hint::black_box(f)(s, &self.v) } }
}

pub fn cstr(x: u64) -> String { serde_json::to_string(&format_args!("{}", x)).unwrap() }
