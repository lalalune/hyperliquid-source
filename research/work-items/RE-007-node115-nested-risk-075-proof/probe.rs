use risk_split::*;
use std::hint::black_box;
fn main() {
    if let Some((ids, slab, x, y, a, s, u, r)) = black_box(None) {
        black_box(split(ids, slab, x, y, a, s, u, r));
    }
}
