use serde::{Serialize, Serializer};
use std::hint::black_box;
#[derive(Hash, Eq, PartialEq)]
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
use std::collections::{BTreeMap, VecDeque};
#[derive(Serialize)]
struct Latest {
    t: chrono::NaiveDateTime,
    v: f64,
}
#[derive(Serialize)]
struct Guard {
    last_bucket: u64,
    bucket_millis: std::num::NonZeroU64,
}
enum Values {
    Tree(BTreeMap<Address, Latest>),
    Queue(VecDeque<(Address, Latest)>),
}
impl Serialize for Values {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Tree(v) => s.collect_seq(v),
            Self::Queue(v) => s.collect_seq(v),
        }
    }
}
#[derive(Serialize)]
struct Median {
    v: Values,
    m: Option<f64>,
    b: Guard,
}
#[derive(Serialize)]
struct Rate {
    risk_free_rate: Median,
}
fn main() {
    type Json<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(
        <Rate as Serialize>::serialize::<&mut Json> as fn(_, _) -> Result<(), serde_json::Error>,
    );
    black_box(
        <Median as Serialize>::serialize::<&mut Json> as fn(_, _) -> Result<(), serde_json::Error>,
    );
}
