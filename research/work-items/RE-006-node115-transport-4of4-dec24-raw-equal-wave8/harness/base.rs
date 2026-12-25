//! Upstream crate with the address type.
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[inline(never)]
pub fn show(ip: &Ipv4Addr) -> String {
    format!("{ip:?}")
}
