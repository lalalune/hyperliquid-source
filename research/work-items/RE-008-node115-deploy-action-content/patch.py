#!/usr/bin/env python3
"""patch.py SRC_DIR: add the fee-scale alias, two buffered readers and six map value shapes to the dex record harness."""
import sys
from pathlib import Path

ALIAS = ('SetMarginModes, SetDeployerFees,', 'SetMarginModes,\n    #[serde(alias = "setFeeScale")]\n    SetDeployerFees,')
RUN = ('pub fn run(b: &[u8]) {\n', 'pub fn run(b: &[u8]) {\n    shapes::run(b);\n')
SHAPES = '''
/// Records that reach the deploy-action names through serde's buffered `Content`, and values that only stand for a size,
/// a drop order and a niche. The field names of the latter mean nothing.
pub mod shapes {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(De)]
    #[serde(untagged)]
    pub enum DeployOrNumber { Deploy(Hip3DeployAction), Number(u64) }

    /// 128 value bytes in the staking records of the harness; #115 has 224 behind the same key.
    #[derive(De)]
    pub struct WideProposal {
        pub title: String, pub description: String, pub end: Time, pub votes: L1Map<User, Vote>, pub proposer: User,
        pub quorum: VoteWeight, pub category: ProposalCategory, pub rest: [u64; 12],
    }
    #[derive(De)]
    pub enum MaybeProposal { Open(WideProposal), Closed }
    #[derive(De)]
    pub struct WideStakes {
        pub max_n_validators: Option<usize>, pub validator_to_stake: L1Map<CValidator, Stake>,
        #[serde(default)] pub hv: BTreeSet<CValidator>, pub rest: [u64; 2],
    }
    #[derive(De)]
    pub struct MapAndList72 { pub map: BTreeMap<u64, u64>, pub list: Vec<u64>, pub rest: [u64; 3] }
    #[derive(De)]
    pub struct MapAndTail88 { pub map: BTreeMap<u64, u64>, pub tail: (u64, u64, Vec<u64>), pub x: u64, pub y: u64, pub z: u64 }
    #[derive(De)]
    pub struct Lists104 { pub named: Vec<(u64, String)>, pub list: Option<Vec<u64>>, pub rest: [u64; 7] }
    #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum FlagOrNumber { Flag(bool), Number(u64) }

    pub fn run(b: &[u8]) {
        json::<DeployOrNumber>(b);
        json::<L1Map<User, MaybeProposal>>(b);
        json::<L1Map<Round, WideStakes>>(b);
        json::<L1Map<UserNonce, MapAndList72>>(b);
        json::<L1Map<UserNonce, MapAndTail88>>(b);
        json::<L1Map<u64, Lists104>>(b);
        json::<L1Map<FlagOrNumber, u64>>(b);
    }
}
'''


def main():
    path = Path(sys.argv[1]) / 'dex.rs'
    text = path.read_text()
    for old, new in (ALIAS, RUN):
        if text.count(old) != 1:
            raise SystemExit(f'{path}: expected one {old!r}')
        text = text.replace(old, new)
    path.write_text(text + SHAPES)


if __name__ == '__main__':
    main()
