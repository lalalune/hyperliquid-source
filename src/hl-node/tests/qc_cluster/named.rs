//! INFERRED #115 RE-012-peer-ingress. Shared synthetic signer history
//! for the saved and directly handed-off named checkpoint tests.
use super::TestCluster;
use global_constants::ChainName;
use node115_abci::state::{
    named_checkpoint_typed::{
        NamedCheckpoint, decode_named_checkpoint,
        stake::{NodeIp, Stake, ValidatorProfile, ValidatorStakes},
    },
    state_maps::Wei,
    state_records::User,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

pub(super) fn checkpoint(bytes: &[u8]) -> (NamedCheckpoint, TestCluster) {
    let mut state = decode_named_checkpoint(bytes).unwrap();
    let mut cluster = TestCluster::with_stakes(
        &[(11, 200), (22, 200), (33, 200), (44, 200), (55, 200)],
        [109, 50],
        0.6,
    );
    cluster.extra_members = cluster.validators.iter().map(|v| v.address).collect();
    state.locus.chn = ChainName::Mainnet;
    let ctx = &mut state.locus.ctx;
    ctx.hardfork.version = 109;
    ctx.hardfork.round = 50;
    ctx.hardfork_height = 11;
    ctx.height = 11;
    ctx.round = 50;
    let mut owners = Vec::new();
    node_runtime::home_node::validator_node_ips(node_runtime::Chain::Mainnet, |key| {
        owners.push(User(*key));
        None
    });
    owners.push(User([
        0x66, 0xbe, 0x52, 0xec, 0x79, 0xf8, 0x29, 0xcc, 0x88, 0xe5, 0x77, 0x8a, 0x25, 0x5e, 0x2c,
        0xb9, 0x49, 0x27, 0x98, 0xfd,
    ]));
    let s = &mut state.c_staking;
    s.validator_to_profile = owners
        .iter()
        .zip(&cluster.validators)
        .map(|(&owner, v)| {
            (
                owner,
                ValidatorProfile {
                    node_ip: NodeIp(Ipv4Addr::new(192, 0, 2, 1)),
                    name: "fixture".into(),
                    description: String::new(),
                    delegations_disabled: false,
                    commission_bps: 0,
                    signer: User(v.address),
                },
            )
        })
        .collect();
    let row = ValidatorStakes {
        max_n_validators: None,
        validator_to_stake: owners
            .iter()
            .enumerate()
            .map(|(n, &owner)| {
                (
                    owner,
                    Stake {
                        e: Wei(7),
                        t: Wei(10 + n as u64),
                    },
                )
            })
            .collect(),
        hv: owners.iter().copied().collect(),
    };
    s.stakes.epoch_values.initial_round = 50;
    s.stakes.epoch_values.round_to_val = BTreeMap::from([(50, row.clone())]);
    s.stakes.current = row;
    s.stakes.current_round = 50;
    s.jailed_signers.epoch_values.initial_round = 50;
    s.jailed_signers.epoch_values.round_to_val = BTreeMap::from([(50, BTreeSet::new())]);
    s.jailed_signers.current = BTreeSet::new();
    s.jailed_signers.current_round = 50;
    (state, cluster)
}
