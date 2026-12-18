use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;

type Changes = SmallMap<String, Option<String>>;
const _: () = assert!(size_of::<(String, Option<String>)>() == 48);

#[derive(Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum Buffered {
    First(Changes),
}

#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Changes>(text)));
        drop(black_box(serde_json::from_str::<Buffered>(text)));
    }
}
