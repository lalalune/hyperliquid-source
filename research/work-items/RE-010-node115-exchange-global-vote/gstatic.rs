//! Only the two external static layouts are needed by the unlinked probe.
#![forbid(unsafe_code)]
use std::{collections::BTreeSet, sync::LazyLock};
pub type Members = BTreeSet<[u8; 20]>;
#[repr(C)]
pub struct Group {
    pub members: Members,
    pub extra: [u64; 2],
}
pub static THREE: LazyLock<Group> = LazyLock::new(|| Group {
    members: Default::default(),
    extra: [0; 2],
});
pub static OTHER: LazyLock<Group> = LazyLock::new(|| Group {
    members: Default::default(),
    extra: [0; 2],
});
