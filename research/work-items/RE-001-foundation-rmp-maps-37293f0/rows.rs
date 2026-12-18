use alt_state_decode::{Time, User};
#[derive(serde::Deserialize, Default)]
pub struct EvmUserState {
    #[serde(default)]
    g: u64,
    #[serde(default)]
    t: usize,
    #[serde(default)]
    b: bool,
    #[serde(default, rename = "T")]
    time: Time,
}
const _: () = assert!(size_of::<(User, EvmUserState)>() == 56);
#[cfg(not(no_append))]
pub fn append(v: &mut Vec<(User, EvmUserState)>, row: (User, EvmUserState)) {
    v.push(row)
}
pub mod levels {
    include!(concat!(env!("LEVEL_PACKET"), "/src/lib.rs"));
}
pub use levels::Price;
pub type LevelRow = (
    Price,
    alt_state_decode::book::Level<alt_state_decode::book::PerpMarket>,
);
pub fn append_level(v: &mut Vec<LevelRow>, row: LevelRow) {
    v.push(row)
}

pub fn collect_levels(
    rows: Vec<LevelRow>,
) -> Option<
    alt_state_decode::L1Map<
        Price,
        alt_state_decode::book::Level<alt_state_decode::book::PerpMarket>,
    >,
> {
    alt_state_decode::L1Map::from_unique_rows(rows)
}
