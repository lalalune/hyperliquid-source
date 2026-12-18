use alt_state_decode::{User, Token};
use std::collections::BTreeSet;
use small_map::SmallMap;
use std::hint::black_box;
type Map = SmallMap<User, BTreeSet<Token>>;
const _: () = assert!(size_of::<(User, BTreeSet<Token>)>() == 48);
#[inline(never)]
pub fn exercise(data: &[u8]) {
    black_box(walk as fn(_));
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}

#[inline(never)]
pub fn walk(set: BTreeSet<Token>) {
    for token in set {
        black_box(token);
    }
}
