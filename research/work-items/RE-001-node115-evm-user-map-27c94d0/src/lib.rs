use alt_state_decode::{Address, Time};
use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct EvmUserState {
    pub g: u64,
    pub t: usize,
    pub b: bool,
    #[serde(rename = "T")]
    pub time: Time,
}

#[derive(Deserialize, PartialOrd, Ord, PartialEq, Eq)]
struct User(Address);
type States = SmallMap<User, EvmUserState>;
const _: () = assert!(size_of::<(User, EvmUserState)>() == 56);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<States>(data)));
    #[cfg(feature = "slice-control")]
    drop(black_box(serde_json::from_slice::<States>(data)));
    #[cfg(not(feature = "slice-control"))]
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<States>(text)));
    }
}
