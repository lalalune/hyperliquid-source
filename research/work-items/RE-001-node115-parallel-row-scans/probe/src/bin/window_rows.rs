//! The scan of the windows alone.
use indexmap::IndexMap;
use rayon::prelude::*;
use std::hint::black_box;
use window::{Account, Row, Value};

type User = [u8; 20];

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn rows(states: &IndexMap<User, Account>) -> Vec<Row> {
    let values = |account: &Account| -> Option<Vec<(u64, Value)>> {
        Some(
            account
                .recent
                .iter()
                .map(|(key, value)| (key, value))
                .filter_map(|(key, value)| if value.words[1] != 0 { Some((*key, *value)) } else { None })
                .collect(),
        )
    };
    states.par_iter().filter_map(|(user, account)| values(account).map(|values| (*user, values))).collect()
}

fn main() {
    black_box(window::push_row as fn(_, _));
    black_box(rows as fn(_) -> _);
}
