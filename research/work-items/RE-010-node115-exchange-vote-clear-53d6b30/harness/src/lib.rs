//! Statics that the probe imports from another crate.
#![forbid(unsafe_code)]
use std::{collections::BTreeSet, sync::LazyLock};

pub type Members = BTreeSet<[u8; 20]>;

pub struct Group {
    pub members: Members,
    pub threshold: u64,
    pub other: u64,
}

/// Layout stand-ins for 0x64efc80 and 0x64efcb0; their members are not needed here.
fn empty() -> Group {
    Group { members: std::hint::black_box(Members::new()), threshold: 0, other: 0 }
}
pub static CHAIN_THREE: LazyLock<Group> = LazyLock::new(empty);
pub static OTHER_CHAINS: LazyLock<Group> = LazyLock::new(empty);
