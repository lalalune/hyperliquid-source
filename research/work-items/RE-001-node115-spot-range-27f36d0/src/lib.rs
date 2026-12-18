use alt_state_decode::{spot_qty, Oid};
use small_map::SmallMap;
use std::hint::black_box;

use alt_state_decode::exch::Spot;

#[derive(serde::Deserialize)]
pub struct Point {
    pub o: Option<Oid>,
    pub p: spot_qty::Px,
}

#[derive(serde::Deserialize)]
pub struct Range {
    pub order_sz: spot_qty::Sz,
    pub points: Vec<Point>,
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Entry(pub Option<Range>);
type Map = SmallMap<Spot, Entry>;
const _: () = assert!(size_of::<(Spot, Entry)>() == 40);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
