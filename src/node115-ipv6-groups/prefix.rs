//! Bounded IPv6 group and address-prefix readers for node #115.
#[path = "lib.rs"]
mod groups;

pub use groups::{read_groups, Groups};

/// Read one IPv6 address prefix in network byte order. Failure leaves the
/// cursor untouched. Callers requiring an exact match must check the remainder.
pub fn read_ipv6_prefix(cursor: &mut &[u8]) -> Option<[u8; 16]> {
    let mut rest = *cursor;
    let mut words = [0; 8];
    let head = read_groups(&mut rest, &mut words, 8);
    if head.count < 8 {
        if head.ipv4_tail {
            return None;
        }
        rest = rest.strip_prefix(b"::")?;
        // Reserve at least one zero word, even if more groups follow.
        let mut suffix = [0; 8];
        let tail = read_groups(&mut rest, &mut suffix, 7 - head.count);
        words[8 - tail.count..].copy_from_slice(&suffix[..tail.count]);
    }
    *cursor = rest;
    Some(std::net::Ipv6Addr::from(words).octets())
}
