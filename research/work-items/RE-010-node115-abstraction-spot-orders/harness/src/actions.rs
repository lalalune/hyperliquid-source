//! Users of the wrappers, in a codegen unit of their own.
use crate::abstraction::SpotOrder;
use crate::locus::*;
use crate::state::*;
use base_l1::User;
use std::hint::black_box;

pub fn run() {
    let s = unsafe { black_box(std::ptr::NonNull::<Exchange>::dangling()).as_mut() };
    let (u, a, k) = black_box((User([1; 20]), Asset::Dex(0), Kind::B(None)));
    let (words, source) = black_box((OrderWords(None, [1; 7]), true));
    let order = || SpotOrder { words, extra: black_box(OrderExtra::Empty), who: &u, source: &source };
    black_box(&s.place_spot(u, a, &k, order()));
    black_box(&s.place_spot_counted(u, a, &k, order()));
    let (p, q, c) = black_box((Place::Spot, Place::Perp(1), None));
    crate::limits::reset(u, s);
    // Varied arguments, so that the callees keep their full signatures.
    s.locus.prepare(&u, 3, p, &k, c.is_some());
    s.locus.refresh(&u, 4, q);
    s.locus.update(&u, 5, p, q, c).ok();
    black_box(s.locus.dexs.at(black_box(1)));
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
