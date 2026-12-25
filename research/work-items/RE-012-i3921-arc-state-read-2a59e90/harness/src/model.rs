//! Protected data and the slow-read report. The value behind the pointer is a placeholder.
use std::{
    hint::black_box,
    sync::{Arc, LazyLock},
};

/// The lock protects one shared pointer and nothing else.
pub type State = Arc<sampler::Shared>;

/// Forced after a read that waited and held for more than three seconds.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// Not generic, so it stays in the codegen unit of this module until link-time optimization. The reader therefore keeps the
/// reply in a register before the acquire load of `force` reaches its body.
pub fn report() {
    LazyLock::force(&REPORT);
}
