use serde::Serializer;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::num::NonZeroU64;

#[derive(Serialize, Default, PartialEq)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Serialize)]
pub struct BucketLimits {
    #[serde(skip_serializing_if = "is_default")]
    pub n: usize,
    pub m: NonZeroU64,
}
#[derive(Serialize, Default, PartialEq)]
pub struct BucketCounter {
    #[serde(skip_serializing_if = "is_default")]
    pub n: u64,
    #[serde(skip_serializing_if = "is_default")]
    pub t: Time,
}
#[derive(Serialize)]
pub struct FpDecimal(pub u64);

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
