use alt_state_decode::{Round, CValidatorStakes};
use small_map::SmallMap;
use std::hint::black_box;

type Map = SmallMap<Round, CValidatorStakes>;
const _: () = assert!(size_of::<(Round, CValidatorStakes)>() == 80);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
    let _ = black_box(std::collections::BTreeSet::<alt_state_decode::CValidator>::new().into_iter());
    drop(black_box(rmp_serde::from_slice::<CValidatorStakes>(data)));
}
