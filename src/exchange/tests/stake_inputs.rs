use exchange::action_dispatch::{
    accounts::AccountState,
    schedule_cancel::{Volume, Volumes},
};
use exchange::stake_requirement::{
    check_stake_requirement, Chain, StakeCheckOutcome, StakeRequirement, UserStakeSnapshot,
    PRE_DEPLOY_ACCOUNT_CAP, TAG_ACCOUNT_CAP_EXCEEDED, TAG_OK,
};

fn volume(scaled: u64) -> Volume {
    Volume {
        scaled,
        raw: u64::MAX,
    }
}

#[test]
fn stake_gate_uses_scaled_volume_for_the_user_and_each_child() {
    let user = [1; 20];
    let child = [2; 20];
    let mut accounts = AccountState::default();
    accounts.staking.user_balances.insert(user, u64::MAX);
    let mut volumes = Volumes {
        perpetual: vec![
            [(user, volume(9)), (child, volume(5))].into(),
            [(child, volume(6))].into(),
        ],
        spot: [
            (user, volume(PRE_DEPLOY_ACCOUNT_CAP - 20)),
            ([3; 20], volume(u64::MAX)),
        ]
        .into(),
    };
    let snapshot = |v: &Volumes| {
        UserStakeSnapshot::<u64> {
            user,
            ..Default::default()
        }
        .with_account_state(&accounts, v, &[child])
    };
    let exact = snapshot(&volumes);
    assert_eq!(
        exact.account_and_sub_account_values,
        [PRE_DEPLOY_ACCOUNT_CAP - 11, 11]
    );
    let extra = Some(StakeRequirement::OutcomeDeployer);
    assert!(matches!(
        check_stake_requirement(Chain::Mainnet, &exact, extra),
        StakeCheckOutcome::Ok { tag: TAG_OK, .. }
    ));
    volumes.spot.insert(child, volume(1));
    let over = snapshot(&volumes);
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &over, extra),
        StakeCheckOutcome::Rejected {
            tag: TAG_ACCOUNT_CAP_EXCEEDED,
            total_required: None
        }
    );
    assert_eq!(
        check_stake_requirement(Chain::Mainnet, &over, None),
        StakeCheckOutcome::Ok {
            tag: TAG_OK,
            total_required: 0
        }
    );
}

#[test]
fn pending_withdrawals_floor_the_available_balance_at_zero() {
    let user = [7; 20];
    let mut accounts = AccountState::default();
    let query = |a: &AccountState| {
        UserStakeSnapshot::<u64> {
            user,
            ..Default::default()
        }
        .with_account_state(a, &Volumes::default(), &[])
        .active_stake
    };
    assert_eq!(query(&accounts), Some(0));
    accounts.staking.user_balances.insert(user, 10);
    for (pending, expected) in [(2, 8), (10, 0), (11, 0), (u64::MAX, 0)] {
        accounts.staking.pending_withdrawals.insert(user, pending);
        assert_eq!(query(&accounts), Some(expected));
    }
}
