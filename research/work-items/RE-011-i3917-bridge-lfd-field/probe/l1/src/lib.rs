//! Stand-in Bridge2 state: field names and order from node 115 0x44d2370; types other than lfd are stand-ins.
use serde::Serialize;
use chrono::NaiveDateTime;
use std::collections::BTreeMap;

#[derive(Serialize, Default)]
pub struct Rec { pub name: String, pub hsc: u64, pub i: BTreeMap<u64, Vec<String>> }

#[derive(Serialize, Default)]
pub struct R { pub r: Rec, pub c: BTreeMap<u64, u64>, pub bteh: Vec<(u64, String)> }

#[derive(Serialize, Default)]
pub struct Bridge {
    pub eth_id_to_deposit_votes: Rec,
    pub finished_deposits_data: Vec<(u64, String)>,
    pub dvp: BTreeMap<String, u64>,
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
