//! Protected data and the slow-read report. Only the shared counter and the total size of the state are observed.
use std::{
    hint::black_box,
    sync::{Arc, LazyLock, atomic::AtomicU64},
};

#[repr(C)]
pub struct State {
    pub before: [u64; 139],
    pub counter: Arc<AtomicU64>,
    pub after: [u64; 2],
}

/// Forced after a read that waited and held for more than three seconds.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// Not generic, so it stays in the codegen unit of this module until link-time optimization. The reader therefore keeps the
/// reply in a register before the acquire load of `force` reaches its body.
pub fn report() {
    LazyLock::force(&REPORT);
}
