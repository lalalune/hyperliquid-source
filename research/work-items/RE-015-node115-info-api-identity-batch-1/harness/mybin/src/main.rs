#![forbid(unsafe_code)]

use mylib::{model::*, save::drive};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn state() -> Box<State> {
    black_box(Box::new(State {
        before_height: [0; 5],
        height: 1,
        before_first: [0; 295],
        first: vec![],
        before_second: [0; 363],
        second: vec![],
    }))
}

fn selection(wide_rows: bool) -> Option<Selection> {
    black_box(Some(Selection { name: None, include_users: true, include_trigger_orders: false, wide_rows }))
}

fn main() {
    drive::<First>(selection, state(), black_box(String::new()));
    drive::<Second>(selection, state(), black_box(String::new()));
}
