//! Address types that the target compiles as foreign to the crate of the vote actions.
use std::net::Ipv4Addr;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
/// Equality over the byte slices.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub H160);
/// One level more.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}
