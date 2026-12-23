#![allow(dead_code, non_snake_case)]
use rmp_serde::decode::Error;
use serde::{de::value::U8Deserializer, Deserialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
};
#[derive(Deserialize)]
enum Orders {
    Small(VecDeque<(u64, u64)>),
    Large(BTreeMap<u64, u64>),
}
#[derive(Deserialize)]
struct UserStateSerde {
    b: BTreeSet<u64>,
    r: VecDeque<u64>,
    U: Option<Orders>,
    u: Orders,
}
#[derive(Deserialize)]
#[serde(from = "UserStateSerde")]
struct BookUserState(BTreeSet<u64>, VecDeque<u64>, Orders);
impl From<UserStateSerde> for BookUserState {
    fn from(s: UserStateSerde) -> Self {
        Self(s.b, s.r, s.U.unwrap_or(s.u))
    }
}
fn main() {
    black_box(<Error as serde::de::Error>::custom::<std::fmt::Arguments> as *const ());
    black_box(BookUserState::deserialize::<U8Deserializer<Error>> as *const ());
}
