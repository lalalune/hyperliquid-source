//! #115 orderbook data projections. These functions are never run against the node.
//! Keep the data probes separate from full consumer matches in the replay.
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{SYSTEM_USER_EE, SYSTEM_USER_FF};
use std::fmt::Debug;

#[unsafe(no_mangle)]
pub static USER_FF: [u8; 20] = SYSTEM_USER_FF;
#[unsafe(no_mangle)]
pub static USER_EE: [u8; 20] = SYSTEM_USER_EE;

// Keep the name table and lengths derived from the same codec and declaration order.
const NAMES: [&str; 5] = [
    Tif::Alo.as_str(),
    Tif::Ioc.as_str(),
    Tif::Gtc.as_str(),
    Tif::FrontendMarket.as_str(),
    Tif::LiquidationMarket.as_str(),
];
#[unsafe(no_mangle)]
pub static TIF_NAMES: [&str; NAMES.len()] = NAMES;
#[unsafe(no_mangle)]
pub static TIF_LENGTHS: [usize; NAMES.len()] = {
    let mut n = [0; NAMES.len()];
    let mut i = 0;
    while i < n.len() {
        n[i] = NAMES[i].len();
        i += 1;
    }
    n
};

#[unsafe(no_mangle)]
pub fn check_reduce_only(reduce_only: bool) {
    assert!(reduce_only);
}

// The three labels and callback order follow the four panic sites. This is a
// template probe only. The concrete callback implementations and the gate are external.
#[unsafe(no_mangle)]
pub fn crossed(book: &dyn Debug, bbo: &dyn Debug, top_orders: &dyn Debug) -> ! {
    panic!("book is crossed book={book:?} bbo={bbo:?} top_orders={top_orders:?}")
}

// Probe the shared initial control group, without allocating or inserting a key.
#[unsafe(no_mangle)]
pub fn new_tracker() -> std::collections::HashMap<[u8; 20], u64> {
    std::collections::HashMap::new()
}
