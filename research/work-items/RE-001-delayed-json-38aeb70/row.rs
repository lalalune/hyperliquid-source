// Model the six outer fields. Payload variants are for sizing and drop glue.
#![allow(dead_code)]
use serde::Deserialize as De;
use std::collections::BTreeMap;
type User = [u8; 20];
mod small {
    #[derive(serde::Deserialize)]
    pub struct DelayedActionId {
        height: u64,
        tx_index: usize,
    }
}
type L1Map<K, V> = BTreeMap<K, V>;
include!("../RE-001-node115-residual-delayed-visitor/layout.rs");

// Instantiate capacity growth in the rlib.
pub fn append(rows: &mut Vec<DelayedAction>, item: DelayedAction) {
    rows.push(item)
}
