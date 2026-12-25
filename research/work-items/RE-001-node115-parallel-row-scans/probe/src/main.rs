//! Parallel scans over a user map that collect one row per user.
#[path = "../../../RE-007-i3912-scan-bridge-helpers/probe/main.rs"]
#[allow(dead_code)]
mod base;

use base::{grades, scan, sweep};
use indexmap::IndexMap;
use rayon::prelude::*;
use state::am::Oracle;
use state::margin_resolver::Store;
use state::{Account, User};
use std::hint::black_box;

/// One element of a user's list, 72 bytes without a drop.
pub type Item = [u64; 9];

pub fn rows(states: &IndexMap<User, Account>, p: &scan::Params, o: &Oracle, st: &Store) -> Vec<(User, Vec<Item>)> {
    let find = |user: &User, account: &Account| -> Vec<Item> {
        let deficits = scan::deficits(account, user, p.req, p.cap, o, st);
        deficits.iter().map(|d| [d.value as u64; 9]).collect()
    };
    states
        .par_iter()
        .filter_map(|(user, account)| {
            let items = find(user, account);
            if items.is_empty() {
                None
            } else {
                Some((*user, items))
            }
        })
        .collect()
}

#[repr(C)]
pub struct Plain {
    pub user: User,
    pub words: [u64; 2],
}

pub fn plain(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Plain> {
    states
        .par_iter()
        .filter_map(|(user, v)| {
            let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
            if x.len() > 3 && user[0] != 0 {
                Some(Plain { user: *user, words: x[0] })
            } else {
                None
            }
        })
        .collect()
}

fn main() {
    black_box(plain as fn(_, _) -> _);
    black_box(state::push_row as fn(_, _));
    black_box(rows as fn(_, _, _, _) -> _);
    black_box(scan::rows_all as fn(_, _, _, _) -> _);
    black_box((scan::rows2_all as fn(_, _) -> _, scan::rows3_all as fn(_, _) -> _));
    black_box((sweep::retain_small as fn(_, _), sweep::retain_large as fn(_, _, _), sweep::mark_keyed as fn(_, _)));
    black_box(grades::grades_of as fn(_, _, _) -> _);
}
