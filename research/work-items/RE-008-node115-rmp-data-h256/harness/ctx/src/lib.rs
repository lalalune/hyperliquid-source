//! Adjacently tagged response enum (type/data) written with rmp_serde; the governanceProposal
//! variant carries an H256 that impl-serde writes as a 0x-prefixed hex string.
pub use primitive_types::{H160, H256};
use serde::Serialize;

#[derive(Serialize)]
pub struct Px {
    pub a: u64,
    pub b: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", tag = "type", content = "data")]
pub enum Resp {
    Default,
    GovernanceProposal(H256),
    TwapOrder(u64),
    UpdateIsolatedMargin(String),
    TopUp(Px),
    Vault(H160),
    Cancel(Vec<u64>),
    Order(bool),
    Agent(Option<u64>),
    Spot(i64),
    Status(String),
    Sub(H160),
    Grant(Px),
    Flag(bool),
    Other(u32),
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
