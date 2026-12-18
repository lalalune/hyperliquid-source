use serde::Serialize;
use std::hint::black_box;
#[derive(Serialize)]
struct Duration(f64);
struct Time(chrono::NaiveDateTime);
#[derive(Serialize)]
struct EmaTracker {
    num: f64,
    denom: f64,
    decay_duration: Duration,
    last_sample_time: Option<Time>,
    n_samples: u64,
}
fn owned(
    v: &EmaTracker,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
fn main() {
    black_box(owned as fn(_, _) -> _);
    black_box(buffer as fn(_, _) -> _);
    black_box(rmp_serde::to_vec::<Dynamic> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Date> as fn(_) -> _);
    black_box(u8::from as fn(rmp::Marker) -> u8);
    black_box(rmp_serde::to_vec::<EmaTracker> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vec<EmaTracker>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Time> as fn(_) -> _);
}

#[inline(never)]
fn send_time<S: serde::Serializer>(
    s: S,
    name: &'static str,
    t: &chrono::NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, "Time", &self.0)
    }
}
#[derive(Serialize)]
struct Date(#[serde(serialize_with = "other")] chrono::NaiveDateTime);
fn other<S: serde::Serializer>(t: &chrono::NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    send_time(s, "DateTime", t)
}
struct Dynamic(&'static str, chrono::NaiveDateTime);
impl Serialize for Dynamic {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, self.0, &self.1)
    }
}
fn buffer(
    d: &Dynamic,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    d.serialize(s)
}
