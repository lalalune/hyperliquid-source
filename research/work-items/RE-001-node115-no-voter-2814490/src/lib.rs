use alt_state_decode::NoVoter;
use small_map::SmallMap;
use std::hint::black_box;

type Map = SmallMap<NoVoter, ()>;
const _: () = assert!(size_of::<(NoVoter, ())>() == 0);


#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}
