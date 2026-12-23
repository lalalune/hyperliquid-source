#![forbid(unsafe_code)]
use serde::Serialize;

#[derive(Serialize)]
pub struct OracleKindMap<T>(pub [T; 3]);

#[derive(Serialize)]
pub enum OracleUpdateSource {
    Oracle,
    ReferenceOracle,
}

#[derive(Serialize)]
pub struct OracleUpdates {
    pub u: OracleKindMap<Vec<(u64, u64)>>,
    pub l: OracleUpdateSource,
}

#[derive(Serialize)]
pub struct Optional {
    pub i: Option<(u64, bool)>,
}

pub mod named {
    use super::*;
    #[inline(never)]
    pub fn write<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}
pub mod compact {
    use super::*;
    #[inline(never)]
    pub fn write<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}
