//! Reader of a validator's network configuration from MessagePack. Names from the node's texts; nothing is run.
mod ips;
pub use ips::SentryIps;
use serde::Deserialize;
use std::hint::black_box;

/// The visitor's `visit_seq` over single bytes is 0x480e170. `H256` stands for the node's type with the same reader.
#[derive(Deserialize)]
pub struct ValidatorConfig {
    pub key: primitive_types::H256,
    #[serde(default)]
    pub sentry_ips: SentryIps,
}

#[inline(never)]
pub fn read(raw: &[u8]) -> bool {
    black_box(rmp_serde::from_slice::<ValidatorConfig>(black_box(raw))).is_ok()
}
