use serde::Serialize;
use chrono::NaiveDateTime;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use primitive_types::H256;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub enum BridgeEvent { #[default] Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, RequestedValidatorSetUpdate, FinalizedValidatorSetUpdate }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct EthEventId { pub b: u64, pub t: u64, pub e: BridgeEvent, pub i: u64, pub h: H256 }


#[derive(Serialize, Default)]
pub struct Rec { pub name: String, pub hsc: u64, pub i: BTreeMap<u64, Vec<String>> }

#[derive(Serialize, Default)]
pub struct R { pub r: Rec, pub c: BTreeMap<u64, u64>, pub bteh: Vec<(u64, String)> }

#[derive(Serialize, Default)]
pub struct Bridge {
    pub eth_id_to_deposit_votes: Rec,
    pub finished_deposits_data: Vec<(u64, String)>,
    pub dvp: VecDeque<(NaiveDateTime, EthEventId)>,
    pub dvpd: f64,
    pub dvs: Vec<String>,
    pub lfd: Option<NaiveDateTime>,
    pub withdrawal_signatures: Rec,
    pub withdrawal_finalized_votes: Rec,
    pub finished_withdrawal_to_time: BTreeMap<u64, NaiveDateTime>,
    pub validator_set_signatures: Rec,
    pub validator_set_finalized_votes: Rec,
    pub bal: u64,
    pub last_pruned_deposit_block_number: u64,
    pub oaw: Option<u64>,
    pub r: R,
}
#[derive(Serialize, Default)] pub struct Fill { pub a: VecDeque<(NaiveDateTime, u64)>, pub b: Vec<(NaiveDateTime, String)> }
