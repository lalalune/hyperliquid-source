//! Instantiate insertion and lookup in a separate codegen unit.
use super::*;
#[inline(never)]
pub fn usage(a: &mut ByToken, b: &mut ByIndex) {
    let i = black_box(3);
    a.insert(i, i);
    b.insert(i, [0; 9]);
    black_box(a.get(&i));
    black_box(b.get(&i));
}
