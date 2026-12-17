use alt_state_decode::{book::{PerpMarket, UntriggeredOrder}, Oid};
use small_map::SmallMap;
use std::hint::black_box;

type Pending = SmallMap<Oid, UntriggeredOrder<PerpMarket>>;
const _: () = assert!(size_of::<(Oid, UntriggeredOrder<PerpMarket>)>() == 224);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Pending>(data)));
    if let Ok(text) = std::str::from_utf8(data) { drop(black_box(serde_json::from_str::<Pending>(text))); }
}
