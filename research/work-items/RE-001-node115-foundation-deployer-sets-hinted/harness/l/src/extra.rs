//! More MessagePack L1Map rows readers whose second crate copy uses the hinted-capacity form.
use crate::{exch, trackers, L1Map, Token, Unvalidated, User};
use std::collections::BTreeSet;
use std::num::NonZeroU32;

#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AbstractionKind { Perp(exch::Perp), Spot(exch::Spot), Token(Token), Pdi(trackers::Pdi), ActivateDexAbstraction, ActivateUnifiedAccount, AllBoleTokens }
pub type Kinds = BTreeSet<AbstractionKind>;
const _: () = assert!(size_of::<AbstractionKind>() == 16);
const _: () = assert!(size_of::<(User, Kinds)>() == 48);

pub fn run(b: &[u8]) {
    crate::walk::<User, Kinds>(std::hint::black_box(Default::default()));
    crate::walk_set::<AbstractionKind>(std::hint::black_box(Default::default()));
    drop(std::hint::black_box(rmp_serde::from_slice::<L1Map<User, Kinds>>(b)));
    drop(std::hint::black_box(rmp_serde::from_slice::<L1Map<Unvalidated<String>, Unvalidated<u64>>>(b)));
    drop(std::hint::black_box(rmp_serde::from_slice::<L1Map<Unvalidated<String>, Unvalidated<NonZeroU32>>>(b)));
}
