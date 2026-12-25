//! RE-006, additional #115 orderbook data-only probes.
//! No link or execution of node code. Layout and branch behavior outside
//! the compared references remain open.
use node115_orderbook::tif_name_codec::Tif;
use std::collections::VecDeque;

// Same recurrence as RE-006-i3915-slab-row and RE-006-i3915-trigger-row.
// Rounding at every multiplication matters. f64::powi is not interchangeable.
const POWERS: [f64; 256] = {
    let mut scale = [1.; 256];
    let mut i = 1;
    while i < scale.len() {
        scale[i] = scale[i - 1] * 10.;
        i += 1;
    }
    scale
};

#[unsafe(no_mangle)]
pub fn scaled(value: f64, places: u8) -> f64 {
    value / POWERS[places as usize]
}

// RE-006-i3915-trigger-row/trigger.rs supplies the two direction labels.
#[unsafe(no_mangle)]
pub fn direction(above: bool) -> &'static str {
    if above { "above" } else { "below" }
}

// These reproduce the compiler's panic templates. The messages follow the
// link and map paths in RE-006-node115-orderbook-ws-thinlto and
// RE-006-node115-level-map-l1map. No claim about the real generic arguments.
#[unsafe(no_mangle)]
pub fn vacant(key: u64) -> ! {
    panic!("expected vacant entry {}", key)
}

#[unsafe(no_mangle)]
pub fn index(map: &mut VecDeque<(usize, u64)>, idx: usize) -> &mut u64 {
    &mut map.get_mut(idx).expect("Out of bounds access").1
}

#[unsafe(no_mangle)]
pub fn checked(result: Result<u64, ()>) -> u64 {
    result.unwrap()
}

#[unsafe(no_mangle)]
pub fn swap(q: &mut VecDeque<u64>, i: usize, j: usize) {
    q.swap(i, j)
}

// Force monomorphization of both standard Option debug labels for this Tif.
#[unsafe(no_mangle)]
pub fn option(value: &Option<Tif>) -> &dyn std::fmt::Debug {
    value
}
