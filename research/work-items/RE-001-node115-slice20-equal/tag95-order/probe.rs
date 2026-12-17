#![allow(dead_code)]
mod tag95_native;
mod tag95_order;
mod tag95_payload;
use tag95_order::Ordered;

#[unsafe(no_mangle)]
pub fn compare(a: &Ordered, b: &Ordered) -> core::cmp::Ordering {
    a.cmp(b)
}

fn main() {
    std::hint::black_box(compare as fn(&Ordered, &Ordered) -> core::cmp::Ordering);
}
