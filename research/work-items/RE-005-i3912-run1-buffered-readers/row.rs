use node115_alt_trading_action_deserialize::{
    vote_global::{Broadcaster, User},
    Action,
};
use serde::Deserialize;
#[derive(Deserialize)]
pub struct EvmTxHash(pub alt_evm_primitives::FixedBytes<32>);
#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}
#[derive(Deserialize)]
pub struct DelayedActionId {
    pub height: u64,
    pub tx_index: usize,
}
#[derive(Deserialize)]
pub struct DelayedAction {
    pub user: User,
    pub action: Action,
    pub id: DelayedActionId,
    pub is_frontend: bool,
    pub expires_after: Option<u64>,
    pub broadcaster: DelayedActionBroadcaster,
}
