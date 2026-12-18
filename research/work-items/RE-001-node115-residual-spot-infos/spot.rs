use serde::Serialize;
use std::hint::black_box;
#[derive(Serialize)]
struct SpotInfo {
    tokens: SideMap,
    deploy_time: Time,
}
struct SideMap([u64; 2]);
struct Time(chrono::NaiveDateTime);
#[inline(never)]
fn send<S: serde::Serializer, T: Serialize>(
    s: S,
    k: &'static str,
    t: &T,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(k, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send(s, "Time", &self.0)
    }
}
impl Serialize for SideMap {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send(s, "SideMap", &self.0)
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
    black_box(owned as fn(_, _) -> _);
    black_box(<SpotInfo as Serialize>::serialize::<&mut Buffer> as fn(_, _) -> _);
    black_box(dynamic as fn(_, _, _) -> _);
    black_box(rmp_serde::to_vec::<SpotInfo> as fn(_) -> _);
}
