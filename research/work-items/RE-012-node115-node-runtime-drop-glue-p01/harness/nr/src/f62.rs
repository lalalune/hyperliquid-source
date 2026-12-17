use crate::*;
pub struct S { s: Option<String>, x: [u64; 5] }
#[inline(never)]
fn mk<const I: usize, const N: usize>(s: S) -> Leaf<Unw<I, N>> { drop(s); leaf() }
async fn f(s: S) { mk::<62, 4>(s).await; leaf::<63, 5, ()>().await; }
pub fn go() -> usize { pf(f) ^ pin::<Unw<62, 4>>() ^ pin::<Unw<63, 5>>() }
