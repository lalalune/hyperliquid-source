//! Stand-in for the crate of the second lazy static. The node's two statics carry separate copies of std's source
//! locations, so they come from two crates.
use std::{hint::black_box, sync::LazyLock};

static MODE: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

pub fn mode() -> &'static [u64; 3] {
    &MODE
}
