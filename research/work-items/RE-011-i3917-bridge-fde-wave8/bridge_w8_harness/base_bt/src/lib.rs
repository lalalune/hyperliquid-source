#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};

pub type Address = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalKey {
    pub user: Address,
    pub nonce: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalTerms {
    pub destination: Address,
    pub amount: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EthEventId {
    pub a: u64,
    pub h: [u8; 32],
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeReqKey {
    pub user: Address,
    pub nonce: u64,
}

#[repr(C)]
pub struct InnerVal64C {
    pub a: [u64; 4],
    pub voters: L1Map<Address, ()>,
}
