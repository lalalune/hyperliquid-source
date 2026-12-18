use alt_state_decode::{book::{PerpMarket, SpotMarket, UntriggeredOrder}, Oid};
use std::hint::black_box;

#[inline(never)]
pub fn exercise(_: &[u8]) {
    const _: () = assert!(size_of::<(Oid, UntriggeredOrder<PerpMarket>)>() == 224);
    const _: () = assert!(size_of::<(Oid, UntriggeredOrder<SpotMarket>)>() == 224);
    black_box(small_map::build::<Oid, UntriggeredOrder<PerpMarket>> as fn(_) -> _);
    black_box(small_map::build::<Oid, UntriggeredOrder<SpotMarket>> as fn(_) -> _);
}
