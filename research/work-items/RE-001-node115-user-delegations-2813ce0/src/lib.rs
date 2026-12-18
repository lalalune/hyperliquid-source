use alt_state_decode::{Time, User, Wei};
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize)]
pub struct Delegation {
    #[serde(alias = "locked_until")]
    pub t: Time,
    #[serde(alias = "wei")]
    pub w: Wei,
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Value(pub alt_state_decode::L1Map<User, Delegation>);

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct Entry(pub Value);
type Map = SmallMap<User, Entry>;

const _: () = assert!(size_of::<(User, Entry)>() == 56);
const _: () = assert!(size_of::<(User, Delegation)>() == 48);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
