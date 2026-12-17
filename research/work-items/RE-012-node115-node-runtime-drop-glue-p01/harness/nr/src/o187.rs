use crate::*;
#[repr(C, align(16))]
pub struct O187 { x: X418<187> }
static LZ: LazyLock<[u64; 3]> = LazyLock::new(|| { if black_box(false) { panic!() } black_box([7; 3]) });
#[inline(never)]
fn o187(x: O187) -> O187 { if let T418::V338 = x.x.t.0 { LazyLock::force(&LZ); } x }
fn mk() -> O187 { black_box(O187 { x: x418(black_box(T418::V3)) }) }
pub fn go() -> usize { black_box(o187(mk())); black_box(o187(mk())); pin::<O187>() ^ pin::<X418<187>>() }
