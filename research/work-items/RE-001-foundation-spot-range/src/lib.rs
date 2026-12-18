#![allow(dead_code)]
use alt_state_decode::{exch::Spot, spot_qty::{Px, Sz}};
use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;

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

type Ranges = SmallMap<Spot, Option<Range>>;
const _: () = assert!(size_of::<(Spot, Option<Range>)>() == 40 && size_of::<Point>() == 24);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Ranges>(data)));
    drop(black_box(rmp_serde::from_slice::<Range>(data)));
    drop(black_box(rmp_serde::from_slice::<Vec<Option<Range>>>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Ranges>(text)));
    }
}
