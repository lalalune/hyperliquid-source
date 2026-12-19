//! Replays RE-008-i3928-signer-weights-emulation/vectors.tsv: the node #115 signer weight
//! builder 0x4224b30 interpreted on its own bytes (ranking, eligibility, row cap, scaling to
//! 1000, protected top-up and signer projection) against `select_epoch_owners` and
//! `signer_weights`.

use std::collections::BTreeMap;

use node115_staking::delegation::UserDelegation;
use node115_staking::{
    ActiveValidatorStake, Address, DelegationState, JailingTime, RegisteredValidator,
    ValidatorLifecycleState, ValidatorProfileInput,
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3928-signer-weights-emulation/vectors.tsv");

fn key(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn fields(s: &str) -> BTreeMap<&str, &str> {
    s.split(';').map(|kv| kv.split_once('=').unwrap()).collect()
}

fn pairs(s: &str) -> Vec<(Address, &str)> {
    if s == "-" {
        return Vec::new();
    }
    s.split('+')
        .map(|row| {
            let (k, v) = row.split_once(':').unwrap();
            (key(k), v)
        })
        .collect()
}

#[test]
fn signer_weight_vectors_match_the_model() {
    let mut cases = 0;
    for line in VECTORS.lines().skip(1) {
        let col: Vec<&str> = line.split('\t').collect();
        let (case, inputs, weights) = (col[0], col[1], col[2]);
        let f = fields(inputs);
        let mut live = ValidatorLifecycleState::default();
        for (owner, signer) in pairs(f["records"]) {
            let profile = ValidatorProfileInput {
                signer: key(signer),
                node_ip: [8, 8, 8, owner[0]],
                name: "v".into(),
                description: "validator".into(),
                commission_bps: 0,
                disable_delegations: false,
            };
            live.validators.insert(
                owner,
                RegisteredValidator {
                    profile,
                    registered_at: JailingTime::default(),
                    last_signer_or_ip_change: JailingTime::default(),
                    total_delegated: 0,
                },
            );
        }
        if f["protected"] != "-" {
            live.protected_validators
                .extend(f["protected"].split('+').map(key));
        }
        let active: BTreeMap<Address, ActiveValidatorStake> = pairs(f["active"])
            .into_iter()
            .map(|(owner, v)| {
                let (min, cur) = v.split_once('/').unwrap();
                let stake = ActiveValidatorStake {
                    epoch_min_stake: min.parse().unwrap(),
                    current_stake: cur.parse().unwrap(),
                };
                (owner, stake)
            })
            .collect();
        let mut delegations = DelegationState {
            min_self_delegation_for_delegations: f["min"].parse().unwrap(),
            ..DelegationState::default()
        };
        for (owner, amount) in pairs(f["self"]) {
            let row = UserDelegation {
                amount: amount.parse().unwrap(),
                locked_until: JailingTime::default(),
            };
            delegations
                .user_delegations
                .insert(owner, BTreeMap::from([(owner, row)]));
        }
        let limit = match f["limit"] {
            "-" => None,
            n => Some(n.parse().unwrap()),
        };
        let selected = live.select_epoch_owners(&active, limit, &delegations);
        let got = live.signer_weights(&selected);
        let want: BTreeMap<Address, u64> = pairs(weights)
            .into_iter()
            .map(|(s, w)| (s, w.parse().unwrap()))
            .collect();
        assert_eq!(got, want, "{case}");
        cases += 1;
    }
    assert_eq!(cases, 32);
}
