//! Clean-room probe: three `SmallMap::retain` instances whose B-tree `lower_bound` matches node #115.
//! Only the key type and the value size shape `lower_bound`; the value fields and the predicate are stand-ins.
use bridge::small_map::SmallMap;
use std::num::NonZeroI32;

/// 24-byte value (stand-in fields).
pub struct V24 {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

/// Fieldless key: derived `Ord` compares discriminants (zero-extended, signed compare).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum K8 {
    A,
    B,
    C,
    D,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum In8 {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
}

/// One-byte niche key: variant 15 holds an 8-value enum, the others are stored as 8..=22.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum K16 {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    P(In8),
}

/// 12-byte time key (days, secs, nanos): signed first word, then two unsigned words.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Time {
    pub days: NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}

#[inline(never)]
#[no_mangle]
pub fn retain_k8(m: &mut SmallMap<K8, V24>, cut: u64) {
    m.retain(|_, v| v.a > cut);
}

#[inline(never)]
#[no_mangle]
pub fn retain_k16(m: &mut SmallMap<K16, V24>, cut: u64) {
    m.retain(|_, v| v.a > cut);
}

#[inline(never)]
#[no_mangle]
pub fn retain_time(m: &mut SmallMap<Time, V24>, cut: u64) {
    m.retain(|_, v| v.a > cut);
}

/// Set of address references; Ipv4Addr ordering compares the four octets (bswap compare).
#[inline(never)]
#[no_mangle]
pub fn retain_ip(s: &mut std::collections::BTreeSet<&std::net::Ipv4Addr>, first: u8) {
    s.retain(|a| a.octets()[0] != first);
}
