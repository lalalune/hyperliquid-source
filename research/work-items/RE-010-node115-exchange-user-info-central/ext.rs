//! The lazily built default row, in a second crate as in RE-010-node115-class-gate-52562e0.
use std::sync::LazyLock;
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class { C0, C1, C2, C3, C4 }
pub struct Info { pub pad: [u64; 7], pub misc: [u8; 4], pub class: Class }
pub static DEFAULT: LazyLock<Info> = LazyLock::new(|| Info { pad: [0; 7], misc: [0; 4], class: Class::C2 });
