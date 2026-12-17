use ruint::Uint;
use std::hint::black_box;

fn divide<const BITS: usize, const LIMBS: usize>() {
    let x = black_box(Uint::<BITS, LIMBS>::MAX);
    let y = black_box(Uint::<BITS, LIMBS>::from(17u64));
    black_box(x.div_rem(y));
}
fn main() {
    divide::<256, 4>();
    divide::<512, 8>();
}
