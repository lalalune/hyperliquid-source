use alt_state_decode::votes::{ValidatorL1VoteAction, ActionTracker};
use small_map::SmallMap;
use std::hint::black_box;

type Active = SmallMap<ValidatorL1VoteAction, ActionTracker>;
const _: () = assert!(size_of::<(ValidatorL1VoteAction, ActionTracker)>() == 304);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Active>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Active>(text)));
    }
}
