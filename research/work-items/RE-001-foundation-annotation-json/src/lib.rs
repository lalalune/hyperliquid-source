mod range;
use alt_state_decode::exch::{Perp, Annotation};
use small_map::SmallMap;
use std::hint::black_box;
type Annotations = SmallMap<Perp, Annotation>;
const _: () = assert!(size_of::<(Perp, Annotation)>() == 120);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    range::exercise(data);
    drop(black_box(rmp_serde::from_slice::<Annotations>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Annotations>(text)));
    }
}
