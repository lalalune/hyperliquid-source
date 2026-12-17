use node115_staking::snapshot::{
    history::{HistoryRows, StakeHistory},
    membership::{StakeRow, StakingView},
};
use node115_staking::*;
use std::io::{self, BufRead};

fn stake(n: u64) -> ActiveValidatorStake {
    ActiveValidatorStake {
        epoch_min_stake: n,
        current_stake: 10,
    }
}

fn cap(n: u8) -> Option<usize> {
    (n < 3).then_some(n as usize)
}

fn main() {
    let now = JailingTime::new(719164, 200, 0);
    for line in io::stdin().lock().lines() {
        let fields: Vec<u8> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [mode, allow, clock, limit, live, amount, voter, arm]: [u8; 8] =
            fields.try_into().unwrap();
        let mut state = ValidatorLifecycleState {
            permissionless: mode != 0,
            ..Default::default()
        };
        state.allowlist.insert([0; 20]);
        for id in 1..=3 {
            if allow & (1 << (id - 1)) != 0 {
                state.allowlist.insert([id; 20]);
            }
            state.validators.insert(
                [id; 20],
                RegisteredValidator {
                    profile: ValidatorProfileInput {
                        signer: [10 + id; 20],
                        node_ip: [8, 8, 8, id],
                        name: "v".into(),
                        description: "test".into(),
                        commission_bps: 0,
                        disable_delegations: false,
                    },
                    registered_at: now,
                    last_signer_or_ip_change: now,
                    total_delegated: 0,
                },
            );
        }
        let d = DelegationState {
            active_stakes: [([1; 20], stake(1)), ([2; 20], stake(5))].into(),
            ..Default::default()
        };
        let row = StakeRow {
            limit: cap(limit),
            active: [([1; 20], stake(amount.into())), ([2; 20], stake(1))].into(),
        };
        let history = StakeHistory {
            anchor: 0,
            rows: HistoryRows::Tree([(1800, row), (1801, StakeRow::default())].into()),
        };
        let view = StakingView {
            history: &history,
            clock: 1999 + u64::from(clock),
            delegations: &d,
            live_limit: cap(live),
        };
        let action = match arm {
            0 => JailingAction::ManualUnjail,
            1 => JailingAction::SelfJail,
            _ => JailingAction::VoteToJail {
                target: [13; 20],
                jail_until: now,
            },
        };
        let signer = [voter; 20];
        if arm == 0 {
            state.jailed_signers.insert(signer);
        }
        let status = view
            .apply_signer_action(&mut state, signer, now, action)
            .map_or_else(|e| e.status_code(), |_| jailing::STATUS_OK);
        println!(
            "{} {} {} {} {}",
            status,
            state.jailed_signers.contains(&signer) as u8,
            state.last_manual_unjail.len(),
            state.jail_votes.len(),
            state.jailed_until.len()
        );
    }
}
