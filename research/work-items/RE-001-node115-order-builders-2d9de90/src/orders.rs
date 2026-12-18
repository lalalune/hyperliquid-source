#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alt_state_decode::{book::{PerpMarket, SpotMarket, UntriggeredOrder}, Oid};
use small_map::SmallMap;
use std::hint::black_box;

macro_rules! market {
    ($m:ty, $data:expr) => {{
        type Pending = SmallMap<Oid, UntriggeredOrder<$m>>;
        const _: () = assert!(size_of::<(Oid, UntriggeredOrder<$m>)>() == 224);
        drop(black_box(rmp_serde::from_slice::<Pending>($data)));
        if let Ok(text) = std::str::from_utf8($data) {
            drop(black_box(serde_json::from_str::<Pending>(text)));
        }
    }};
}

#[inline(never)]
pub fn exercise(data: &[u8]) {
    market!(PerpMarket, data);
    market!(SpotMarket, data);
}
