use node115_base::api_url::socket_url_suffix;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

#[test]
fn explicit_ipv4_port_is_never_defaulted_or_elided() {
    for (port, expected) in [
        (0, "://192.0.2.7:0/"),
        (80, "://192.0.2.7:80/"),
        (u16::MAX, "://192.0.2.7:65535/"),
    ] {
        assert_eq!(
            socket_url_suffix(SocketAddr::from(([192, 0, 2, 7], port))),
            expected
        );
    }
}

#[test]
fn ipv6_scope_is_literal_and_only_present_when_nonzero() {
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let suffix = |scope| socket_url_suffix(SocketAddr::V6(SocketAddrV6::new(ip, 443, 0, scope)));
    assert_eq!(suffix(0), "://[fe80::1]:443/");
    assert_eq!(suffix(7), "://[fe80::1%7]:443/");
}
