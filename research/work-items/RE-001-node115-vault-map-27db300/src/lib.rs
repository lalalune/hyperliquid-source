use alt_state_decode::{trackers::Vault, Address};
use small_map::SmallMap;
use std::hint::black_box;

#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct User(Address);

type Vaults = SmallMap<User, Vault>;
const _: () = assert!(size_of::<(User, Vault)>() == 208);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Vaults>(data)));
    drop(black_box(serde_json::from_slice::<Vaults>(data)));
}
