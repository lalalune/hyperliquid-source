//! Keep the lazy mark inserts addressable. No target code executes.
#![forbid(unsafe_code)]
#[path = "../../../src/clearinghouse/src/asset_mark.rs"]
pub mod asset_mark;
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
#[path = "../../../src/clearinghouse/src/oracle_notional.rs"]
pub mod oracle_notional;

use asset_mark::{Dexes, Error, ExchangeDexes, WideDexes};
use l1_map::{Entry, L1Map};
use std::hint::black_box;

type Marks = Entry<'static, u64, u64>;

fn retain<F: FnOnce() -> u64>(_: F) {
    black_box(Marks::or_insert_with::<F> as fn(Marks, F) -> &'static mut u64);
}

/// The callers store a third word that the target bodies never read.
fn capture<const N: usize>(dexes: &Dexes<N>, asset: &u64, unread: &u64) {
    retain(move || {
        let mark = dexes.mark(asset);
        let _unread = unread;
        mark
    });
}

/// The map helpers and error glue are shared with other code in the node.
#[inline(never)]
pub fn shared_map(marks: &mut L1Map<u64, u64>, asset: u64, mark: u64) -> Option<u64> {
    marks.insert(asset, mark)
}

#[inline(never)]
pub fn shared_error(error: Error) {
    drop(error);
}

#[inline(never)]
pub fn roots() {
    black_box(capture::<248> as fn(&ExchangeDexes, &u64, &u64));
    black_box(capture::<614> as fn(&WideDexes, &u64, &u64));
}
