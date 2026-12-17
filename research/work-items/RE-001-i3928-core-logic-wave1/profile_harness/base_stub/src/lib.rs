#![forbid(unsafe_code)]

use std::net::Ipv4Addr;

pub fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (o[0] == 192 && o[1] == 0 && o[2] == 0 && o[3] != 9 && o[3] != 10)
        || ip.is_documentation()
        || ip.is_broadcast())
}
