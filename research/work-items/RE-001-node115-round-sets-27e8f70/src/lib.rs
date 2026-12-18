use alt_state_decode::{User, Round};
use small_map::SmallMap;
use std::{collections::BTreeSet, hint::black_box};

type Rounds = SmallMap<Round, BTreeSet<User>>;

#[inline(never)]
pub fn exercise(data: &[u8]) {
    black_box(walk as fn(_));
    drop(black_box(rmp_serde::from_slice::<Rounds>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Rounds>(text)));
    }
}

#[inline(never)]
pub fn walk(users: BTreeSet<User>) {
    for user in users {
        black_box(user);
    }
}
