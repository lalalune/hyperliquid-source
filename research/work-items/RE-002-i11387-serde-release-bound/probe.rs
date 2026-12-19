// MIT. Probe for RE-002 #11387: does serde/serde_core/serde_derive 1.0.228 vs
// 1.0.229 change generated code?  Exercises derive shapes and attributes plus
// the in-place sequence visitors whose source changed between the releases.
#![allow(dead_code)]

use serde::de::value::{Error as ValueError, SeqDeserializer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, LinkedList, VecDeque};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Named {
    pub a_field: u64,
    #[serde(rename = "b", alias = "bee")]
    pub b_field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c: Option<i32>,
    #[serde(skip)]
    pub d: u8,
    pub e: Vec<u16>,
    pub f: BTreeMap<String, f64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Tuple(pub u8, pub i128, pub String);

#[derive(Serialize, Deserialize, Debug)]
pub struct Newtype(pub u32);

#[derive(Serialize, Deserialize, Debug)]
pub struct Unit;

#[derive(Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub struct Transparent {
    inner: u64,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Borrowed<'a> {
    #[serde(borrow)]
    pub s: Cow<'a, str>,
    pub r: &'a str,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Flattened {
    pub id: u32,
    #[serde(flatten)]
    pub rest: HashMap<String, u64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Generic<T, U> {
    pub value: T,
    #[serde(bound(deserialize = "U: Deserialize<'de>", serialize = "U: Serialize"))]
    pub other: Option<Box<Generic2<U>>>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Generic2<U> {
    pub u: U,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum External {
    Unit,
    New(u64),
    Tup(u8, u16),
    Struct { x: i64, y: bool },
    #[serde(rename = "renamed")]
    Renamed,
    #[serde(skip)]
    Skipped,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Internal {
    A { x: u32 },
    B(Named),
    C,
    #[serde(other)]
    Other,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "t", content = "c")]
pub enum Adjacent {
    A(u32),
    B { s: String },
    C,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(untagged)]
pub enum Untagged {
    Int(i64),
    Text(String),
    Pair(u8, u8),
    Obj { k: u32 },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
#[serde(try_from = "u8", into = "u8")]
pub struct Checked(u8);

impl TryFrom<u8> for Checked {
    type Error = &'static str;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        if v < 100 { Ok(Checked(v)) } else { Err("too big") }
    }
}

impl From<Checked> for u8 {
    fn from(c: Checked) -> u8 {
        c.0
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct WithAttr {
    #[serde(serialize_with = "ser_hex", deserialize_with = "de_hex")]
    pub v: u64,
    #[serde(default = "default_seven")]
    pub w: u32,
}

fn default_seven() -> u32 {
    7
}

fn ser_hex<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{v:x}"))
}

fn de_hex<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    u64::from_str_radix(&s, 16).map_err(serde::de::Error::custom)
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(remote = "std::time::Duration")]
pub struct DurationDef {
    #[serde(getter = "std::time::Duration::as_secs")]
    secs: u64,
    #[serde(getter = "std::time::Duration::subsec_nanos")]
    nanos: u32,
}

impl From<DurationDef> for std::time::Duration {
    fn from(d: DurationDef) -> Self {
        std::time::Duration::new(d.secs, d.nanos)
    }
}

// Monomorphise the derived impls with serde's own value (de)serializers so the
// generated code reaches codegen.
#[inline(never)]
pub fn de_named(items: Vec<u64>) -> Result<Tuple, ValueError> {
    Tuple::deserialize(SeqDeserializer::new(items.into_iter().map(|v| v as i64)))
}

#[inline(never)]
pub fn de_external(s: &str) -> Result<External, ValueError> {
    use serde::de::IntoDeserializer;
    External::deserialize(IntoDeserializer::<ValueError>::into_deserializer(s))
}

#[inline(never)]
pub fn de_untagged(v: i64) -> Result<Untagged, ValueError> {
    use serde::de::IntoDeserializer;
    Untagged::deserialize(IntoDeserializer::<ValueError>::into_deserializer(v))
}

#[inline(never)]
pub fn de_adjacent(items: Vec<u32>) -> Result<Adjacent, ValueError> {
    Adjacent::deserialize(SeqDeserializer::new(items.into_iter()))
}

#[inline(never)]
pub fn de_internal(pairs: Vec<(&'static str, &'static str)>) -> Result<Internal, ValueError> {
    Internal::deserialize(serde::de::value::MapDeserializer::new(pairs.into_iter()))
}

#[inline(never)]
pub fn de_flattened(pairs: Vec<(&'static str, u64)>) -> Result<Flattened, ValueError> {
    Flattened::deserialize(serde::de::value::MapDeserializer::new(pairs.into_iter()))
}

#[inline(never)]
pub fn de_named_map(pairs: Vec<(&'static str, &'static str)>) -> Result<Named, ValueError> {
    Named::deserialize(serde::de::value::MapDeserializer::new(pairs.into_iter()))
}

#[inline(never)]
pub fn de_checked(v: u8) -> Result<Checked, ValueError> {
    use serde::de::IntoDeserializer;
    Checked::deserialize(IntoDeserializer::<ValueError>::into_deserializer(v))
}

// The source change between 1.0.228 and 1.0.229 is in seq_impl!'s
// SeqInPlaceVisitor; reach it for every seq_impl! collection.
macro_rules! in_place {
    ($name:ident, $ty:ty) => {
        #[inline(never)]
        pub fn $name(place: &mut $ty, items: Vec<u32>) -> Result<(), ValueError> {
            Deserialize::deserialize_in_place(SeqDeserializer::new(items.into_iter()), place)
        }
    };
}

in_place!(in_place_heap, BinaryHeap<u32>);
in_place!(in_place_btreeset, BTreeSet<u32>);
in_place!(in_place_list, LinkedList<u32>);
in_place!(in_place_hashset, HashSet<u32>);
in_place!(in_place_deque, VecDeque<u32>);
in_place!(in_place_vec, Vec<u32>);
