//! The formatter of an address and the formatter of a reference to one.
use base::NodeIp;
use std::fmt;
use std::net::Ipv4Addr;

#[no_mangle]
pub fn one(x: &NodeIp, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(x, f)
}

#[no_mangle]
pub fn two(x: &&NodeIp, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(x, f)
}

#[no_mangle]
pub fn table() -> [&'static dyn fmt::Debug; 3] {
    static A: NodeIp = NodeIp::Ip(Ipv4Addr::LOCALHOST);
    static B: &NodeIp = &A;
    static C: Ipv4Addr = Ipv4Addr::LOCALHOST;
    [&A, &B, &C]
}
