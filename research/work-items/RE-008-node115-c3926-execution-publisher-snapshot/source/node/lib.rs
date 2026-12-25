//! Projection of one epoch for the published execution state. MIT.
use bl::{Address, L1Map};
use std::collections::{BTreeSet, VecDeque};

/// The payload of an epoch, after its round.
#[repr(C)]
pub struct Epoch {
    pub stakes: stake::Stakes,
    pub active: BTreeSet<Address>,
}

/// Signer of each validator. Stand-in for the context at +0xd88 of the state.
pub struct Signers(pub VecDeque<(Address, Address)>);

impl Signers {
    pub fn signer(&self, validator: &Address) -> Address {
        self.0.binary_search_by(|row| row.0.cmp(validator)).ok().map_or(*validator, |i| self.0[i].1)
    }

    pub fn signers(&self, validators: &BTreeSet<Address>) -> BTreeSet<Address> {
        validators.iter().map(|validator| self.signer(validator)).collect()
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Projection {
    pub weights: L1Map<Address, u64>,
    pub signers: BTreeSet<Address>,
}

/// 0x4dff980.
pub fn project(chain: bl::Chain, epoch: &Epoch, signers: &Signers) -> Projection {
    let weights = stake::weights(&epoch.stakes, chain as u8).into_iter().collect();
    let signers = signers.signers(&epoch.active).into_iter().collect();
    Projection { weights, signers }
}

type Built = (L1Map<Address, u64>, L1Map<Address, u64>, BTreeSet<Address>, BTreeSet<Address>);

/// Scaffolding: a second caller of each callee, which #115 has too. Without one they are inlined.
pub fn other(rows: Vec<(Address, u64)>, map: L1Map<Address, u64>, set: BTreeSet<Address>, active: &BTreeSet<Address>, signers: &Signers) -> Built {
    (L1Map::from_rows(rows), map.into_iter().collect(), set.into_iter().collect(), signers.signers(active))
}
