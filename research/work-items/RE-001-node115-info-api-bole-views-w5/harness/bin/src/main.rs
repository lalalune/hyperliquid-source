#![forbid(unsafe_code)]
#![allow(dead_code)]

mod user_max;

use base::{
    Address, BolePool, Reserve, SmallMap, keep_btree_iter_next, keep_get_mut, keep_insert,
    keep_remove, keep_search,
};
use hl_l1::reserve_view::{ReserveView, SpotMeta, bole_reserve_view};
use std::collections::BTreeMap;
use std::hint::black_box;
use user_max::{Exchange, Summary, bole_user_max, eval_token, make_summary};

fn main() {
    black_box(bole_reserve_view as fn(usize, &BolePool, &SpotMeta) -> Option<ReserveView>);
    black_box(bole_user_max as fn(&Exchange, &Address) -> (Option<f64>, Summary));
    black_box(make_summary as fn(&Exchange, &Address, bool, bool, bool) -> Summary);
    black_box(eval_token as fn(&Exchange, Address, usize, &Summary) -> Option<f64>);
    black_box(
        keep_search as for<'a, 'b> fn(&'a SmallMap<usize, Reserve>, &'b usize) -> Option<&'a Reserve>,
    );
    black_box(
        keep_get_mut
            as for<'a, 'b> fn(&'a mut BTreeMap<usize, Reserve>, &'b usize) -> Option<&'a mut Reserve>,
    );
    black_box(keep_insert as fn(&mut BTreeMap<usize, Reserve>, usize, Reserve) -> Option<Reserve>);
    black_box(keep_remove as fn(&mut BTreeMap<usize, Reserve>, &usize) -> Option<Reserve>);
    black_box(
        keep_btree_iter_next
            as for<'a> fn(
                &mut std::collections::btree_map::Iter<'a, usize, Reserve>,
            ) -> Option<(&'a usize, &'a Reserve)>,
    );
}
