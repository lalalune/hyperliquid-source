#![forbid(unsafe_code)]
#![allow(dead_code)]

#[derive(serde::Deserialize)]
struct BugAlertAck {
    code_location: String,
    last_seen_before: chrono::NaiveDateTime,
}

use serde::{de::{self, SeqAccess, Visitor}, Deserialize, Deserializer};
use serde::Deserialize as De;
use std::fmt;

include!("qty.rs");

#[derive(Deserialize)]
struct Point {
    #[serde(default)]
    o: Option<u64>,
    p: Px,
}

#[derive(Deserialize)]
struct Range {
    order_sz: Sz,
    points: Vec<Point>,
}

#[inline(never)]
pub fn exercise(input: &str) {
    use std::hint::black_box;
    let _ = black_box(serde_json::from_str::<Vec<BugAlertAck>>(input));
    let _ = black_box(serde_json::from_str::<Option<Range>>(input));
    let _ = black_box(serde_json::from_str::<Vec<Option<Range>>>(input));
}

