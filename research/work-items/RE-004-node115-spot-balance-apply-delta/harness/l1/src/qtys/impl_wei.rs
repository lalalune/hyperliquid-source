//! Wei arithmetic (node 115 file l1/src/qtys/impl_wei.rs; other lines not recovered).
use super::*;
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

checked_sub_assign!(Wei);
