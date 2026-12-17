#![forbid(unsafe_code)]
use crate::sub::*;
use serde::Serialize;

#[derive(Serialize)]
pub struct PinStrings {
    pub a: String,
    pub b: String,
    pub c: String,
    pub d: String,
    pub e: f64,
    pub f: f64,
    pub g: u64,
    pub h: u64,
    pub i: bool,
    pub j: bool,
    pub k: Secs,
    pub l: Secs,
    pub m: Secs,
    pub n: Secs,
}

#[inline(never)]
pub fn pin_other(p: &PinStrings, h: &Hash32) -> (Vec<u8>, Vec<u8>) {
    (
        serde_json::to_vec_pretty(p).unwrap(),
        serde_json::to_vec_pretty(h).unwrap(),
    )
}
