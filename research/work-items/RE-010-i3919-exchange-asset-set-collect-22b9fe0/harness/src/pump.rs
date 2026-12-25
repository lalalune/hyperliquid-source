//! CGU weight devices: instances of core::iter::adapters (try_process, GenericShunt) and of core::iter::adapters::map
//! (Map) with local closures, so that the units holding those library modules outweigh the vector and raw-vector units.
use std::hint::black_box;
pub struct Wrap(pub u64);
impl FromIterator<u8> for Wrap {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = u8>>(i: I) -> Self { let mut s = 0; for x in i { s += x as u64; } Wrap(s) }
}
fn nexts<I: Iterator>(i: I) -> (I, fn(&mut I) -> Option<I::Item>) { (i, <I as Iterator>::next) }
#[inline(never)]
fn shunt<I: Iterator<Item = Option<u8>>>(i: I) -> Option<Wrap> { i.collect() }
macro_rules! pump {
    ($n:ident: $($k:literal)*) => { $(
        black_box(nexts(black_box(0..$n).map(|x| x.wrapping_mul($k) ^ $k)));
        black_box(shunt(black_box(0..$n).map(|x| if x == $k { None } else { Some(x as u8 ^ $k) })));
    )* };
}
#[inline(never)]
pub fn pump(n: u64) {
    pump!(n: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
}
