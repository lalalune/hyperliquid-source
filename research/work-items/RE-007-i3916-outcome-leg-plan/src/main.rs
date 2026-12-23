#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use outcome_plan::{Input, Plan, State};
use std::hint::black_box;

fn main() {
    let f: fn(&State, Input) -> Option<Plan> = State::outcome_leg_plan;
    let input = Input { legs: black_box(vec![(1, 2)]), outcome: 3, units: black_box(4), token: 5 };
    let r = black_box(f)(&State, input);
    black_box(&r);
}
