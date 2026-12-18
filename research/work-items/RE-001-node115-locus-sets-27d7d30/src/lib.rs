use alt_state_decode::{exch::{Perp, Spot}, trackers::Pdi, Token, User};
use small_map::SmallMap;
use std::collections::BTreeSet;
use std::hint::black_box;

// Variant order from the seven strings at 0x642f400.
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum AbstractionKind {
    Perp(Perp),
    Spot(Spot),
    Token(Token),
    Pdi(Pdi),
    ActivateDexAbstraction,
    ActivateUnifiedAccount,
    AllBoleTokens,
}

type Map = SmallMap<User, BTreeSet<AbstractionKind>>;
const _: () = assert!(size_of::<(User, BTreeSet<AbstractionKind>)>() == 48);
#[inline(never)]
pub fn exercise(data: &[u8]) {
    black_box(walk as fn(_));
    drop(black_box(rmp_serde::from_slice::<Map>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Map>(text)));
    }
}

#[inline(never)]
pub fn walk(set: BTreeSet<AbstractionKind>) {
    for token in set {
        black_box(token);
    }
}
