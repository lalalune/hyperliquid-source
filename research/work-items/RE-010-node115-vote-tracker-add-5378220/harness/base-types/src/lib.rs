//! Address types that the target compiles as foreign to the crate of the vote actions.
//!
//! With these types inside that crate, derived `VoteGlobalAction::clone` copies two variants field by field.
//! With them here, rustc folds both variants into one whole-value copy, as the target does.
use std::net::Ipv4Addr;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}
