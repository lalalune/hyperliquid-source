use alt_state_decode::Unvalidated;
use serde::{Deserialize, __private229::de::{Content, ContentDeserializer}};
use small_map::SmallMap;
use std::hint::black_box;

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
// Layout representative only. The inner newtype name is unknown.
struct Coin(String);
type Changes = SmallMap<Unvalidated<Coin>, Option<Unvalidated<Coin>>>;
const _: () = assert!(size_of::<(Unvalidated<Coin>, Option<Unvalidated<Coin>>)>() == 48);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Changes>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Changes>(text)));
    }
    let raw = black_box(Content::Bytes(data));
    drop(black_box(Changes::deserialize(ContentDeserializer::<serde_json::Error>::new(raw))));
    let raw = black_box(Content::Bytes(data));
    drop(black_box(Changes::deserialize(ContentDeserializer::<rmp_serde::decode::Error>::new(raw))));
}
