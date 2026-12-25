//! Users of the wrappers, in a codegen unit of their own.
use crate::abstraction::{Lending, Op};
use crate::locus::*;
use crate::state::*;
use base_l1::User;
use std::hint::black_box;

pub fn run() {
    let s = unsafe { black_box(std::ptr::NonNull::<Exchange>::dangling()).as_mut() };
    let (u, a, k) = black_box((User([1; 20]), Asset::Dex(0), Kind::B(None)));
    let op = black_box(Lending { amount: [1; 2], token: 1, kind: Op::B });
    black_box(&s.lend(&u, &op));
    s.discard(black_box(base_l1::L1Err::NoDex));
    let (p, q, c) = black_box((Place::Spot, Place::Perp(1), None));
    crate::limits::reset(u, s);
    // Varied arguments, so that the callees keep their full signatures.
    s.locus.prepare(&u, 3, p, &k, c.is_some());
    s.locus.refresh(&u, 4, q);
    s.locus.update(&u, 5, p, q, c).ok();
    black_box(s.locus.moved(&u, 6, q, p, black_box(Some(1))));
    black_box((a, s.locus.reserves.0.get(&black_box(7)).is_some()));
    black_box(s.locus.dexs.at(black_box(1)));
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
