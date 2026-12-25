//! Clean-room models of node #115 node-runtime IPv4 rule lookup twins:
//! - 0x4d56a00 (781 B): PeerRules allow lookup with private->public LazyLock translation fallback
//! - 0x4d566f0 (769 B): PeerRules block lookup (inverted allow lookup via get_or_insert fallback)
//! MIT licensed.
#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::{hint::black_box, net::Ipv4Addr, sync::LazyLock};

static PRIVATE_TO_PUBLIC: LazyLock<Vec<(Ipv4Addr, Ipv4Addr)>> =
    LazyLock::new(|| black_box(Vec::new()));

#[repr(C)]
pub struct RuleVal {
    pub head: [u64; 3],
    pub blocked: bool,
    pub pad: [u8; 7],
}

#[inline(always)]
fn translate(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    if ip.is_private() {
        PRIVATE_TO_PUBLIC
            .iter()
            .find_map(|&(priv_ip, pub_ip)| (ip == priv_ip).then_some(pub_ip))
    } else {
        Some(ip)
    }
}

#[inline(always)]
fn lookup_one(map: &L1Map<Ipv4Addr, RuleVal>, ip: Ipv4Addr) -> Option<bool> {
    map.get(&ip).map(|v| !v.blocked)
}

/// Model of node #115 0x4d56a00 (781 B).
#[inline(never)]
pub fn f_4d56a00(map: &L1Map<Ipv4Addr, RuleVal>, ip: Ipv4Addr) -> Option<bool> {
    let translated = translate(ip);
    let direct = lookup_one(map, ip);
    if let Some(pub_ip) = translated {
        if let Some(b) = lookup_one(map, pub_ip) {
            return direct.or(Some(b));
        }
    }
    direct
}

/// Model of node #115 0x4d566f0 (769 B).
#[inline(never)]
pub fn f_4d566f0(map: &L1Map<Ipv4Addr, RuleVal>, ip: Ipv4Addr) -> Option<bool> {
    let translated = translate(ip);
    let mut direct = lookup_one(map, ip);
    if let Some(pub_ip) = translated {
        if let Some(b) = lookup_one(map, pub_ip) {
            direct.get_or_insert(b);
        }
    }
    direct.map(|b| !b)
}

#[inline(never)]
pub fn extra_get(map: &L1Map<Ipv4Addr, RuleVal>, ip: &Ipv4Addr) -> Option<bool> {
    black_box(map.get(ip));
    map.get(ip).map(|v| v.blocked)
}

fn main() {
    black_box((
        f_4d56a00 as *const (),
        f_4d566f0 as *const (),
        extra_get as *const (),
    ));
}
