// Shared body of the two state-layout crates (`l`, `l2`); each defines `N`, the padding before the dex list.
pub use i3925cvb::*;
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

/// Stand-in body: opaque uses, enough of them that the closure stays out of line.
#[macro_export]
macro_rules! bb { ($($e:expr);*) => { $( if black_box(false) { panic!() } black_box($e); )* } }
#[path = "."]
pub mod a {
    #[path = "state.rs"]
    pub mod state;
    pub use state::*;
}


/// Only gives the VecDeque codegen unit enough weight to stay separate from this crate's own unit.
pub mod bulk {
    use super::*;
    macro_rules! v { ($($n:ident $k:expr),*) => { $(
        #[inline(never)]
        pub fn $n(d: &mut VecDeque<([u8; $k], u64)>, e: &[u8; $k]) -> Option<([u8; $k], u64)> {
            let i = d.binary_search_by(|(x, _)| x.cmp(e)).unwrap_or_else(|i| i);
            let m: &L1Map<[u8; $k], [u64; $k]> = black_box(unsafe { &*(d as *const _ as *const _) });
            if m.get(e).is_some() || m.get(&[1; $k]).is_some() { return None; }
            d.insert(i, (*e, 1));
            d.make_contiguous().sort();
            d.remove(i / 2)
        } )*
        pub fn all() { $( black_box($n as usize); )* }
    } }
    v!(a 3, b 5, c 7, d 9, e 11, f 13, g 15, h 17, i 19, j 21, k 23, l 25);
}
