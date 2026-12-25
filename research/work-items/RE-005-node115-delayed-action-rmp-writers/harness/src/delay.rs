//! Actions that wait for their time.
use crate::{addr::*, bits::FixedBytes, l1_map::L1Map, time::*};
use serde::{Serialize, Serializer};

/// Stand-in for the action enum: 240 bytes with a writer of its own.
pub struct Action([u64; 30]);
impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0[..].serialize(s) }
}

#[derive(Serialize)]
pub enum Broadcaster { Evm(FixedBytes<32>), Broadcaster(User) }

#[derive(Serialize)]
pub struct DelayedActionId { pub height: u64, pub tx_index: usize }

#[derive(Serialize)]
pub struct DelayedAction {
    pub user: User,
    pub action: Action,
    pub id: DelayedActionId,
    pub is_frontend: bool,
    pub expires_after: Option<u64>,
    pub broadcaster: Broadcaster,
}

#[derive(Serialize)]
pub struct ActionDelayer {
    pub delayed_actions: L1Map<Time, Vec<DelayedAction>>,
    pub user_to_n_delayed_actions: L1Map<User, usize>,
    pub ldb: L1Map<User, Time>,
    pub n_total_delayed_actions: usize,
    pub max_n_delayed_actions: usize,
    pub delay_scale: f64,
}
