// SPDX-License-Identifier: MIT
//! The checks that the #115 account class setter `0x2c767d0` makes before it
//! changes the class byte at +0x3c of an account's row
//! (`research/work-items/RE-012-i11358-account-class-setter-admission`).
//!
//! The five abstraction actions call it: `userDexAbstraction`,
//! `userPortfolioMargin` and `userSetAbstraction` with flag 1, and
//! `agentEnableDexAbstraction` and `agentSetAbstraction` with flag 0. Only the
//! low bytes of the mode and the flag are read.

/// The vault reply, "Vault may not perform this action."
pub const TAG_VAULT: u16 = 0x15;
/// "Cannot set abstraction for deployer or fee recipient"
pub const TAG_DEPLOYER: u16 = 0x17f;
/// "Abstraction transition not allowed"
pub const TAG_TRANSITION: u16 = 0x181;

/// What `0x2c767d0` does with one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Rejected(u16),
    /// `0x1a2` without a write: the account already has the class.
    Unchanged,
    /// The paths at `0x2c76d9e` and `0x2c771ac`, which may move balances and
    /// write the class. They are not reconstructed.
    Transition,
}

/// The account's facts that the setter reads, in its order.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// The account is in the vault collection at exchange +0xa18.
    pub vault: bool,
    /// The account is the deployer or fee recipient of a present perpetual
    /// DEX record (+0x7c8), the deployer of a listed token (+0x6c8, +0xb0),
    /// or an active outcome deployer (`0x420e470`). Read only for a mode of 2 or more.
    pub deployer: bool,
    /// Byte +0x3c of the row that `0x2a8a770` returns.
    pub class: u8,
}

pub fn admit(facts: Facts, mode: u8, flag: bool) -> Outcome {
    if facts.vault {
        return Outcome::Rejected(TAG_VAULT);
    }
    if mode >= 2 && facts.deployer {
        return Outcome::Rejected(TAG_DEPLOYER);
    }
    if flag {
        if mode == facts.class {
            return Outcome::Unchanged;
        }
        // `test bpl, 0xfd`
        return if mode & 0xfd == 0 { Outcome::Rejected(TAG_TRANSITION) } else { Outcome::Transition };
    }
    // `bt 0x1a, class`: classes 1, 3 and 4 never change here; others only to 3.
    if (0x1a >> (facts.class & 31)) & 1 == 1 || mode != 3 {
        return Outcome::Rejected(TAG_TRANSITION);
    }
    Outcome::Transition
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str =
        include_str!("../../../../research/work-items/RE-012-i11358-account-class-setter-admission/vectors.tsv");

    #[test]
    fn every_interpreted_outcome_of_node_115() {
        let mut rows = 0;
        for line in VECTORS.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            let bit = |i: usize| f[i] == "1";
            let num = |i: usize| f[i].parse::<u8>().unwrap();
            let facts = Facts { vault: bit(0), deployer: bit(1) || bit(2), class: num(3) };
            let want = match f[6] {
                "transition" => Outcome::Transition,
                "0x1a2" => Outcome::Unchanged,
                tag => Outcome::Rejected(u16::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap()),
            };
            assert_eq!(admit(facts, num(4), bit(5)), want, "{line}");
            rows += 1;
        }
        assert_eq!(rows, 130);
    }

    #[test]
    fn a_mode_below_two_does_not_read_the_deployers() {
        let facts = Facts { deployer: true, ..Facts::default() };
        assert_eq!(admit(facts, 0, true), Outcome::Unchanged);
        assert_eq!(admit(facts, 1, false), Outcome::Rejected(TAG_TRANSITION));
        assert_eq!(admit(facts, 2, true), Outcome::Rejected(TAG_DEPLOYER));
    }
}
