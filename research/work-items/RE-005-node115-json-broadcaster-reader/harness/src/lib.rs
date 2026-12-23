include!("account.rs");
use alt_evm_primitives::FixedBytes;
use serde::Deserialize;
#[derive(Deserialize)]
pub struct EvmTxHash(pub FixedBytes<32>);
#[derive(Deserialize)]
pub struct Broadcaster(pub account::Address);
#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}
#[inline(never)]
pub fn one(b: &str) -> serde_json::Result<DelayedActionBroadcaster> { serde_json::from_str(b) }
#[inline(never)]
pub fn many(b: &str) -> serde_json::Result<Vec<DelayedActionBroadcaster>> { serde_json::from_str(b) }
#[inline(never)]
pub fn hashes(b: &str) -> serde_json::Result<Vec<FixedBytes<32>>> { serde_json::from_str(b) }
