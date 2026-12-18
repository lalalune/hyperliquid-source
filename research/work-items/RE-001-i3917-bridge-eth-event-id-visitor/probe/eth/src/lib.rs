// Probe for the EthEventId deserialize visitor of #115 (MIT). Field names and aliases follow
// src/node115-alt-trading-action-deserialize; the hash is primitive-types H256 with impl-serde. Nothing is run.
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
pub enum EthEventKind {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Deserialize)]
pub struct EthEventId {
    #[serde(alias = "block_number")]
    pub b: u64,
    #[serde(alias = "tx_index")]
    pub t: u64,
    #[serde(alias = "event_type")]
    pub e: EthEventKind,
    #[serde(alias = "event_index")]
    pub i: u64,
    #[serde(alias = "tx_hash")]
    pub h: primitive_types::H256,
}

#[inline(never)]
pub fn read(raw: &[u8]) -> bool {
    black_box(rmp_serde::from_slice::<EthEventId>(black_box(raw))).is_ok()
}
