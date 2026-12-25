//! Independently authored DelayedAction MessagePack deserialization library model
//! for node #115 action-wire byte-matching (0x18edd30, 0x31ed0f0, 0x4acfff0, 0x2f98810).
//! Compiled offline against repo vendored crates; never executed against captured node #115.

use node115_alt_trading_action_deserialize::types::{Address, H256};
use node115_alt_trading_action_deserialize::vote_global::User;
use node115_alt_trading_action_deserialize::Action;
use serde::Deserialize;

#[derive(Deserialize, Clone, Copy)]
pub struct Round(pub u64);

#[derive(Deserialize, Clone, Copy)]
pub struct ExpiresAfter(pub u64);

#[derive(Deserialize)]
pub struct DelayedActionId {
    pub height: Round,
    pub tx_index: usize,
}

#[derive(Deserialize)]
pub struct EvmTxHash(pub H256);

#[derive(Deserialize)]
pub struct Broadcaster(pub Address);

#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}

#[derive(Deserialize)]
pub struct DelayedAction {
    pub user: User,
    pub action: Action,
    pub id: DelayedActionId,
    pub is_frontend: bool,
    pub expires_after: Option<ExpiresAfter>,
    pub broadcaster: DelayedActionBroadcaster,
}

const _: () = {
    use std::mem::offset_of;
    assert!(std::mem::size_of::<DelayedAction>() == 328);
    assert!(offset_of!(DelayedAction, expires_after) == 0);
    assert!(offset_of!(DelayedAction, action) == 16);
    assert!(offset_of!(DelayedAction, id) == 256);
    assert!(offset_of!(DelayedAction, user) == 272);
    assert!(offset_of!(DelayedAction, is_frontend) == 292);
    assert!(offset_of!(DelayedAction, broadcaster) == 293);
};

pub fn decode_one(b: &[u8]) -> Result<DelayedAction, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_vec(b: &[u8]) -> Result<Vec<DelayedAction>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_actions(b: &[u8]) -> Result<Vec<Action>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_ids(b: &[u8]) -> Result<Vec<DelayedActionId>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_expiries(b: &[u8]) -> Result<Vec<Option<ExpiresAfter>>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_broadcasters(
    b: &[u8],
) -> Result<Vec<DelayedActionBroadcaster>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_users(b: &[u8]) -> Result<Vec<User>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_bool(b: &[u8]) -> Result<bool, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_ignored(b: &[u8]) -> Result<serde::de::IgnoredAny, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
pub fn decode_value(b: &[u8]) -> Result<serde_json::Value, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
