//! Reduce-only sweep from Book::insert_order (node 115 callers 0x5901dd0 and 0x5909b30).
//!
//! The resting order ids of a user are kept in a VecDeque<u64>. The sweep keeps the ids whose order still
//! reduces the position and moves the others to a second list. Target: the Vec<u64>::from_iter instance at
//! 0x5b7f350 and its copy 0x5b8a3a0; the predicate is the closure 0x59442e0 matched by
//! RE-004-i3908-p02a-small-readers (same body as check_59442e0 there). Names are invented.

use std::collections::VecDeque;
use std::hint::black_box;

use hl_i3908_p02a_one::fast::{find, FastMap};

use crate::orders::{position, Order, User};

/// Rebuilds ids from the ids whose order is live and still reduces the position of the user.
#[inline(never)]
pub fn sweep_5b7f350(
    ids: &mut VecDeque<u64>,
    index: &FastMap<usize>,
    orders: &Vec<Order>,
    asset: &usize,
    accounts: &u64,
    user: &User,
    out: &mut Vec<u64>,
) {
    *ids = ids
        .iter()
        .copied()
        .filter(|&item| {
            let Some(&index) = find(index, &item) else { return false };
            let Some(order) = orders.get(index).filter(|order| order.tag != 2) else { return false };
            // accounts is reborrowed so that the closure captures the u64 place, as in the node.
            let (asset, accounts) = (*asset, &*accounts);
            let user = *user;
            let is_buy = order.is_buy;
            let size = position(accounts, user, asset);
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
    black_box(sweep_5b7f350 as fn(&mut VecDeque<u64>, &FastMap<usize>, &Vec<Order>, &usize, &u64, &User, &mut Vec<u64>));
}
