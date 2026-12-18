use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;
#[derive(Serialize)]
struct Time(chrono::NaiveDateTime);
#[derive(Serialize)]
struct SideMap([u64; 2]);
struct SpotInfo {
    tokens: SideMap,
    deploy_time: Time,
}
struct Version {
    version: Option<Revision>,
    time: Time,
}
#[inline(never)]
fn field<M: SerializeStruct, T: Serialize>(
    s: &mut M,
    key: &'static str,
    v: &T,
) -> Result<(), M::Error> {
    s.serialize_field(key, v)
}
macro_rules! record {
    ($t:ident,$first:ident,$second:ident) => {
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut st = s.serialize_struct(stringify!($t), 2)?;
                field(&mut st, stringify!($first), &self.$first)?;
                st.serialize_field(stringify!($second), &self.$second)?;
                st.end()
            }
        }
    };
}
record!(Version, version, time);
record!(SpotInfo, tokens, deploy_time);
fn main() {
    type Pretty =
        serde_json::Serializer<&'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    type Obj = <&'static mut Pretty as Serializer>::SerializeStruct;
    black_box(field::<Obj, SideMap> as fn(_, _, _) -> _);
    black_box(field::<Obj, Option<Revision>> as fn(_, _, _) -> _);
    black_box(serde_json::to_vec_pretty::<Vec<SpotInfo>> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<Vec<Version>> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<SpotInfo> as fn(_) -> _);
    black_box(serde_json::to_vec_pretty::<Version> as fn(_) -> _);
}
struct Revision([u8; 20]);
impl Serialize for Revision {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 42];
        s.serialize_str(hex_text::to_hex_raw(&mut buf, &self.0, false))
    }
}
