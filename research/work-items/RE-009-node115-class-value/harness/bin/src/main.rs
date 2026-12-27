use std::hint::black_box;
use val_l1::valuation::Exchange;

mod jemalloc;

fn main() {
    black_box(Exchange::class_value as fn(&_, _, &_) -> _);
}
