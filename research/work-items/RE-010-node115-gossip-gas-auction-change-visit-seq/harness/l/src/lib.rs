//! RE-010 harness (MIT): serde-derived Deserialize for GossipPriorityGasAuctionChange through rmp-serde.
//!
//! Type shapes follow research/work-items/RE-008-alt-exchange-book-multi/harness/l/src/votes.rs,
//! except the first field of EnableAndRestart, which #115 shows to be a NonZeroU64 newtype.
#![forbid(unsafe_code)]
use serde::Deserialize;
use std::hint::black_box;
use std::num::NonZeroU64;

#[derive(Deserialize)]
pub struct Unvalidated<T>(pub T);
type Un<T> = Unvalidated<T>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GasAuctionChangeParams {
    pub d: Option<Un<NonZeroU64>>,
    pub s: Option<Un<u64>>,
    pub i: Option<Un<NonZeroU64>>,
    pub m: Un<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GossipPriorityGasAuctionChange {
    #[serde(rename = "D")]
    Disable,
    #[serde(rename = "E")]
    EnableAndRestart { n: Un<NonZeroU64>, p: GasAuctionChangeParams },
}

/// Other decoders in the same program, so serde's invalid_length keeps its generic
/// (data, vtable) signature as it does in #115 instead of being specialised to few callers.
macro_rules! context {
    ($($n:ident $e:ident $t:ty),*) => {$(
        #[derive(Deserialize)]
        pub struct $n(pub $t);
        #[derive(Deserialize)]
        pub enum $e { X { a: $n, b: Pair }, Y }
    )*
        pub fn context(b: &[u8]) { $(drop(black_box(rmp_serde::from_slice::<$e>(black_box(b)).is_ok()));)* }
    };
}
#[derive(Deserialize)]
pub enum Pair { A([u64; 4]), B([u64; 4]) }
context!(C0 E0 u64, C1 E1 i64, C2 E2 f64, C3 E3 (u32, u32), C4 E4 [u32; 2], C5 E5 u32, C6 E6 Option<u32>, C7 E7 (u8, u64));

pub fn exercise_all(b: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<GossipPriorityGasAuctionChange>(black_box(b)).is_ok()));
    context(b);
}
