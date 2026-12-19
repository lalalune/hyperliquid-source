//! Clean-room model of the consensus block context that the abci state writer serializes.
//! Field names, order and types are read from the #115 MessagePack writer (0x4d93030) and its JSON twin (0x4d92d00).
pub use chrono::{DateTime, NaiveDateTime};
use serde::Serialize;

/// Hardfork marker: protocol version and the round it took effect.
#[derive(Serialize, Clone, Copy)]
pub struct Hardfork {
    pub version: u64,
    pub round: u64,
}

#[derive(Serialize, Clone, Copy)]
pub struct Round(pub u64);

#[derive(Serialize, Clone, Copy)]
pub struct SystemNonce(pub u64);

#[derive(Serialize)]
pub struct AbciContext {
    pub hardfork_height: u64,
    pub hardfork: Hardfork,
    pub height: u64,
    pub tx_index: Option<u64>,
    pub round: Round,
    pub time: NaiveDateTime,
    pub prev_time: NaiveDateTime,
    pub next_oid: u64,
    pub next_lid: u64,
    pub next_twap_id: u64,
    pub system_nonce: SystemNonce,
    pub use_system_nonce: bool,
    pub mac: u64,
}

#[derive(Serialize)]
pub struct HardforkHolder {
    pub hardfork: Hardfork,
    pub n: u64,
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub f1: bool,
    pub f2: bool,
    pub f3: bool,
}

pub mod named {
    #[inline(never)]
    pub fn w<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}

pub mod compact {
    #[inline(never)]
    pub fn w<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}
