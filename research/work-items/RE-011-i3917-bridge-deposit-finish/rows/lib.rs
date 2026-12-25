//! Row types of the deposit maps. They live upstream of the step, so the
//! ring growth for `Pending` is compiled here and called from there.
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventKey {
    pub block_number: u64,
    pub t: u64,
    pub event: Event,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time(pub u32, pub u32, pub u32);

pub type Pending = VecDeque<(Time, EventKey)>;

pub fn queue(pending: &mut Pending, row: (Time, EventKey)) {
    pending.push_back(row)
}
