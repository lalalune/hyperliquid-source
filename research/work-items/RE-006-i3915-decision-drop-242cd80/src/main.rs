// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::any::Any;
use std::hint::black_box;

use node115_orderbook_decision_drop::{drop_via_dyn, Decision};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let boxed: Box<dyn Any> = black_box(Box::new(Decision {
        failed: None,
        fill: None,
        left: 0,
        reason: 0,
    }));
    drop_via_dyn(boxed);
}
