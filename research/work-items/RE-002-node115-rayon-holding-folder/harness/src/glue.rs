//! Shared fillers. `weight` compiles to nothing, but every codegen unit that calls it gets a copy: modules that call the same copies overlap and
//! are merged by rustc. A build device, not recovered code.
use super::*;
use rayon::iter::plumbing::{Folder, UnindexedConsumer};
use user_state::weight;

pub trait Glue { fn glue(&self, x: u64) -> u64; }
macro_rules! glue { ($t:ty) => { impl Glue for $t { #[inline(never)] fn glue(&self, x: u64) -> u64 { weight::<22>(weight::<21>(x)) } } }; }
#[cfg(g0)] glue!(rayon::iter::Map<rayon::vec::IntoIter<u8>, fn(u8) -> u8>);
#[cfg(g1)] glue!(rayon::iter::FilterMap<rayon::vec::IntoIter<u8>, fn(u8) -> Option<u8>>);
/// A one-item iterator with a long `#[inline]` driver: it is copied into the module of the caller, here `rayon::iter::extend`.
pub struct Long(pub u64);
impl ParallelIterator for Long {
    type Item = u64;
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<u64>>(self, c: C) -> C::Result {
        black_box(weight::<22>(weight::<21>(self.0)));
        c.into_folder().consume(self.0).complete()
    }
}
#[inline(never)]
pub fn long_extend(v: &mut Vec<u64>, x: u64) { v.par_extend(Long(x)) }
#[inline(never)]
pub fn long_join(a: u64, b: u64) -> (u64, u64) { rayon::join(move || weight::<31>(a), move || weight::<32>(b)) }
pub fn keep() {
    #[cfg(g0)] black_box(<rayon::iter::Map<rayon::vec::IntoIter<u8>, fn(u8) -> u8> as Glue>::glue as *const ());
    #[cfg(g1)] black_box(<rayon::iter::FilterMap<rayon::vec::IntoIter<u8>, fn(u8) -> Option<u8>> as Glue>::glue as *const ());
    #[cfg(g2)] black_box(long_extend as *const ());
    #[cfg(g3)] black_box(long_join as *const ());
}
