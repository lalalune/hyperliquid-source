#![forbid(unsafe_code)]
//! Sweep of a user's resting order ids after a perp fill.
use std::collections::VecDeque;
use std::hint::black_box;

use crate::fast::FastMap;
use crate::sign::{signed, Market, Pos, User};

#[inline(never)]
pub fn sweep_2346ea0(
    ids: &mut VecDeque<u64>,
    index: &FastMap<usize>,
    orders: &Vec<Market>,
    asset: &u64,
    accounts: &Pos,
    user: &User,
    out: &mut Vec<u64>,
) {
    *ids = ids
        .iter()
        .copied()
        .filter(|&item| {
            let Some(&index) = index.get(&item) else { return false };
            let Some(order) = orders.get(index).filter(|order| order.tag != 2) else { return false };
            let (asset, accounts) = (*asset, &*accounts);
            let user = *user;
            let is_buy = order.is_buy;
            let size = signed(accounts, user, asset);
            if size == 0 || is_buy != (size > 0) {
                out.push(item);
                return false;
            }
            true
        })
        .collect::<Vec<u64>>()
        .into();
}

#[inline(never)]
pub fn anchor_sweep() {
    black_box(sweep_2346ea0 as fn(&mut VecDeque<u64>, &FastMap<usize>, &Vec<Market>, &u64, &Pos, &User, &mut Vec<u64>));
}
