//! Stand-in for the S323 er element of node #115: three fields named p, P and c, each left out when absent.
//! Layout read by the target bodies: c tag at 0 and value at 8, p at 16, P at 24 (p and P absent when 0).
//! The skip predicates use map_or; Option::is_none here gives other branch code (see README).
use serde::Serialize;
use std::num::NonZeroU64;

fn none(c: &Option<u64>) -> bool {
    c.map_or(true, |_| false)
}

fn nz_none(v: &Option<NonZeroU64>) -> bool {
    v.map_or(true, |_| false)
}

#[derive(Serialize)]
pub struct Pc {
    #[serde(skip_serializing_if = "nz_none")]
    pub p: Option<NonZeroU64>,
    #[serde(rename = "P", skip_serializing_if = "nz_none")]
    pub pp: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "none")]
    pub c: Option<u64>,
}
