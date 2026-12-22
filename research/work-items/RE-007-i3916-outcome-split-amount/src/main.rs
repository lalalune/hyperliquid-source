use outcome_split::{Env, SpotState, User};
use outcome_split_ext::Decimals;
use std::hint::black_box;

fn main() {
    let state = SpotState { pairs: vec![1, 2] };
    let env = Env { a: 3, b: 4, decimals: Decimals { table: vec![5] } };
    let text = String::from("12");
    let check: fn(&SpotState, &User, u64, Option<&String>, &Env) -> Result<Option<u64>, u8> =
        SpotState::outcome_split_amount;
    let r = black_box(check)(&state, &User([black_box(1); 20]), black_box(2), Some(&text), &env);
    let keep: [fn(&Decimals, &String) -> u64; 2] = [outcome_split::keep_unwrap_or, outcome_split::keep_match];
    let is_ok: fn(&Decimals, &String) -> bool = outcome_split::keep_is_ok;
    let ok: fn(&Decimals, &String) -> Option<u64> = outcome_split::keep_ok;
    black_box((keep, is_ok, ok));
    println!("{:?}", r);
}
