use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct SideMap([usize; 2]);
pub struct Time(chrono::NaiveDateTime);
pub struct SpotInfo {
    tokens: SideMap,
    deploy_time: Time,
}
#[cfg_attr(json, inline(never))]
#[cfg_attr(not(json), inline)]
fn field<M: SerializeStruct, T: Serialize>(
    s: &mut M,
    k: &'static str,
    v: &T,
) -> Result<(), M::Error> {
    s.serialize_field(k, v)
}
impl Serialize for SpotInfo {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = s.serialize_struct("SpotInfo", 2)?;
        field(&mut o, "tokens", &self.tokens)?;
        o.serialize_field("deploy_time", &self.deploy_time)?;
        o.end()
    }
}
#[inline(always)]
fn send<S: serde::Serializer, T: Serialize>(
    s: S,
    k: &'static str,
    t: &T,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(k, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Time", &self.0)
    }
}
impl Serialize for SideMap {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("SideMap", &self.0)
    }
}
type Buffer = rmp_serde::Serializer<Vec<u8>>;
fn owned(v: &SpotInfo, s: &mut Buffer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
fn dynamic(k: &'static str, v: &SpotInfo, s: &mut Buffer) -> Result<(), rmp_serde::encode::Error> {
    send(&mut *s, k, &v.tokens.0)?;
    send(s, k, &v.deploy_time.0)
}
fn main() {
    type Pretty =
        serde_json::Serializer<&'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    type Obj = <&'static mut Pretty as Serializer>::SerializeStruct;
    keep(field::<Obj, SideMap> as fn(_, _, _) -> _);
    keep(serde_json::to_vec_pretty::<SpotInfo> as *const ());
    keep(serde_json::to_vec_pretty::<Vec<SpotInfo>> as *const ());
    keep(owned as fn(_, _) -> _);
    keep(<SpotInfo as Serialize>::serialize::<&mut Buffer> as fn(_, _) -> _);
    keep(dynamic as fn(_, _, _) -> _);
    keep(rmp_serde::to_vec::<SpotInfo> as fn(_) -> _);
}
