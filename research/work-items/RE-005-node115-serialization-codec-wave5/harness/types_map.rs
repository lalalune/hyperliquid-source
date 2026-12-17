#![forbid(unsafe_code)]
//! Clean-room types_crate hosting driftsort_main monomorphization across CGUs for node #115 0x4de6210.
use bincode_fork::*;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

impl Decode for NodeIp {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match <u32 as Decode>::decode(d)? {
            0 => Ok(NodeIp::Ip(Decode::decode(d)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "NodeIp",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
                found,
            }),
        }
    }
}

pub struct PeerConnectionStatus {
    pub verified: bool,
    pub connection_count: usize,
}

impl Decode for PeerConnectionStatus {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            verified: Decode::decode(d)?,
            connection_count: Decode::decode(d)?,
        })
    }
}

#[inline]
pub fn cmp_key<K: Ord, V>(a: &(K, V), b: &(K, V)) -> std::cmp::Ordering {
    a.0.cmp(&b.0)
}

#[inline(never)]
pub fn host_sort(rows: &mut [(NodeIp, PeerConnectionStatus)]) {
    rows.sort_by(cmp_key);
}
