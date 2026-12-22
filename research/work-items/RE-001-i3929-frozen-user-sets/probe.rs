use serde::{ser::SerializeMap, Serialize, Serializer};
use std::{collections::BTreeSet, hint::black_box};
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct User([u8; 20]);
impl Serialize for User {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(hex::encode(&mut [0; 42], &self.0, false))
    }
}
struct Users(BTreeSet<User>);
impl Serialize for Users {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        emit(s, &self.0)
    }
}
#[inline(never)]
fn emit<S: Serializer>(s: S, users: &BTreeSet<User>) -> Result<S::Ok, S::Error> {
    s.collect_seq(users)
}
#[derive(Default, Serialize)]
struct Data {
    #[serde(with = "indexmap::map::serde_seq")]
    user_to_data: indexmap::IndexMap<[u8; 20], [u64; 10]>,
}
#[derive(Default, Serialize)]
struct Other {
    a: String,
    b: Vec<u32>,
    c: Option<[u8; 3]>,
    d: Vec<u8>,
    e: u64,
    f: u32,
    g: [String; 2],
    h: Vec<u64>,
}
fn main() {
    let mut v = Vec::new();
    let mut w = serde_json::Serializer::pretty(&mut v);
    let f = <Data as Serialize>::serialize::<
        &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
    > as fn(_, _) -> Result<(), serde_json::Error>;
    black_box(f)(black_box(&Data::default()), black_box(&mut w)).unwrap();
    black_box(Other::default()).serialize(&mut w).unwrap();
    black_box(w);

    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    type Map<'a> = <Pretty<'a> as Serializer>::SerializeMap;
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Option<Users>> as *const ());
}
mod hex;
