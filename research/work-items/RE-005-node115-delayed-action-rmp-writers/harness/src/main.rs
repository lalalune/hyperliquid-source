//! Roots for the writers of delayed actions, and fillers that move the codegen-unit partition. Nothing here is run.
#![allow(dead_code, unexpected_cfgs)]
use pre as _;
mod addr;
mod bits;
mod delay;
mod l1_map;
mod time;
mod users;
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
pub struct State { pub delayer: delay::ActionDelayer, pub others: users::Others }

#[inline(never)]
fn named(x: &State) -> Vec<u8> { rmp_serde::to_vec_named(x).unwrap() }

macro_rules! steps {
    ($w:ident 0) => { for i in 0..16 { $w[i] = $w[i].wrapping_mul($w[(i + 7) & 15] | 1).rotate_left(i as u32) ^ $w[(i + 3) & 15]; } };
    ($w:ident 1) => { steps!($w 0); steps!($w 0); steps!($w 0); steps!($w 0); };
    ($w:ident 2) => { steps!($w 1); steps!($w 1); steps!($w 1); steps!($w 1); };
    ($w:ident 3) => { steps!($w 2); steps!($w 2); steps!($w 2); steps!($w 2); };
}
/// Filler. A method belongs to the codegen unit of the module of its type.
trait Weight {
    #[inline(never)]
    fn weigh<const K: u64>(w: &mut [u64; 16]) { w[0] ^= K; steps!(w 3); }
}
macro_rules! fillers {
    ($c:meta, $t:ty: $($k:literal)*) => { #[cfg($c)] black_box::<&[fn(&mut [u64; 16])]>(&[$(<$t as Weight>::weigh::<$k>),*]); };
}
macro_rules! weights { ($($t:ty),*) => { $(impl Weight for $t {})* }; }
weights!(addr::H160, bits::FixedBytes<1>, delay::Broadcaster, time::Round, l1_map::L1Map<u8, u8>, users::Others, rmp_serde::Serializer<u8>, rmp_serde::config::DefaultConfig, rmp::Marker, Option<u8>, Vec<u8>, State);

fn main() {
    black_box(named as fn(&_) -> _);
    fillers!(wa, addr::H160: 0 1 2 3 4 5 6 7);
    fillers!(wa2, addr::H160: 8 9 10 11 12 13 14 15 16 17 18 19);
    fillers!(wb, bits::FixedBytes<1>: 0 1 2 3 4 5 6 7);
    fillers!(wd, delay::Broadcaster: 0 1 2 3 4 5 6 7);
    fillers!(wd2, delay::Broadcaster: 8 9 10 11 12 13 14 15 16 17 18 19);
    fillers!(wt, time::Round: 0 1 2 3 4 5 6 7);
    fillers!(wm, l1_map::L1Map<u8, u8>: 0 1 2 3 4 5 6 7);
    fillers!(wu, users::Others: 0 1 2 3 4 5 6 7);
    fillers!(wr, rmp_serde::Serializer<u8>: 0 1 2 3 4 5 6 7);
    fillers!(wr2, rmp_serde::Serializer<u8>: 8 9 10 11 12 13 14 15 16 17 18 19);
    fillers!(wk, rmp::Marker: 0 1 2 3 4 5 6 7);
    fillers!(wo, Option<u8>: 0 1 2 3 4 5 6 7);
    fillers!(wv, Vec<u8>: 0 1 2 3 4 5 6 7);
    fillers!(ws, State: 0 1 2 3 4 5 6 7);
}
