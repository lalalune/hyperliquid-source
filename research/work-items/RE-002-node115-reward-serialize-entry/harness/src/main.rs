#![forbid(unsafe_code)]

use node115_reward_entry::{direct_json, referenced_json, Direct, Referenced, U128};
use std::hint::black_box;

fn main() {
    let value = Some(vec![vec![U128::from(1u64)]]);
    let direct = black_box(direct_json(black_box(&Direct(value.clone()))));
    let referenced = black_box(referenced_json(black_box(&Referenced(value))));
    black_box((direct, referenced));
}
