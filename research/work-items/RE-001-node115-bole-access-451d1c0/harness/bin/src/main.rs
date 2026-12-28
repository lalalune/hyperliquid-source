#![forbid(unsafe_code)]

use base::l1_map::L1Map;
use base::{Enabled, Kind, Op, Reserve, State, Units};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

fn main() {
    let mut m = BTreeMap::new();
    let r = Reserve {
        pad0: [0; 9],
        liquidity_48: 1,
        pad1: [0; 12],
    };
    let _ = black_box(base::keep_insert(&mut m, 1, r));
    let _ = black_box(base::keep_remove(&mut m, 1));
    let _ = black_box(base::keep_get_mut(&mut m, 1));
    let d = VecDeque::new();
    let _ = black_box(base::keep_search(&d, 1));
    let s = State {
        pad0: [0; 11],
        reserves: L1Map::Large(m),
        pad1: [0; 0x14a - 0x78],
        block_borrow: false,
        require_supply_liquidity: false,
        enabled: Enabled::On,
        block_borrow_and_withdraw: false,
    };
    let k = Kind::Plain;
    let _ = black_box(hl_l1::bole::access::allowed(
        black_box(&k),
        black_box(Op::Supply(Units(1))),
        black_box(1),
        black_box(&s),
    ));
}
