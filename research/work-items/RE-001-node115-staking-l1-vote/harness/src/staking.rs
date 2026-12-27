// SPDX-License-Identifier: MIT
//! The parts of the staking state that a vote reads, and functions of other crates. Only their signatures matter here.
use crate::l1_map::L1Map;
use crate::{Address, Status};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

/// The address of a validator or of its signer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Validator(pub Address);
#[derive(Clone, Copy)]
pub struct Stake(pub u64);

/// Weights by validator and the share of them that a vote needs.
#[repr(C)]
pub struct Weights {
    pub by_validator: L1Map<Validator, Stake>,
    pub fraction: f64,
}

impl Weights {
    pub fn has(&self, validator: Validator) -> bool {
        self.by_validator.contains_key(&validator)
    }
}

#[allow(dead_code)]
#[repr(C)]
pub struct Staking {
    a: [u64; 6],
    pub signers: BTreeSet<Address>, // 0x30
    b: [u64; 82],
    pub active: BTreeSet<Address>, // 0x2d8
    c: [u64; 13],
    d: [u8; 4],
    pub open: bool, // 0x35c
}

#[allow(improper_ctypes)]
unsafe extern "Rust" {
    /// 0x4224b30: the weights by signer of the active validators, from a row of the history.
    safe fn active_signers(staking: &Staking, chain: Chain, row: &Staking) -> L1Map<Validator, u64>;
    /// 0x3c3f5a0: the signer in the profile of a validator.
    safe fn profile_signer(staking: &Staking, validator: Address) -> Result<Validator, Status>;
    /// 0x4224130: the current stakes of the active validators.
    safe fn current_weights(chain: Chain, staking: &Staking) -> L1Map<Validator, Stake>;
}

impl Staking {
    #[inline]
    pub fn active_signers(&self, chain: Chain) -> L1Map<Validator, u64> {
        active_signers(self, chain, self)
    }
    /// The signer of a validator. Signers and validators have one key type here: the tree search 0x35be880 is shared.
    #[inline]
    pub fn signer(&self, validator: Address) -> Result<Validator, Status> {
        profile_signer(self, validator)
    }
    pub fn vote_weights(&self, chain: Chain, fraction: f64) -> Result<Weights, Status> {
        Ok(Weights { by_validator: current_weights(chain, self), fraction })
    }
}
