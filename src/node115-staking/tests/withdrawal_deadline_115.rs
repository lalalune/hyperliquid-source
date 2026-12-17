//! RE-008 #3928, Linux x86-64 #115
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
//! See RE-008-node115-staking-withdrawal-queue/maturity-deadline.
use node115_staking::{
    JailingTime as Time, QueuedWithdrawal, StakingChain::*, WithdrawalQueueError,
    WithdrawalQueueState,
};

#[test]
fn leap_second_and_ordinary_requests_share_a_bucket_and_release_together() {
    let user = [1; 20];
    // Final second of 2016, then the leap second at the same fraction.
    let ordinary = Time::new(736_329, 86_399, 500_000_000);
    let leap = Time::new(736_329, 86_399, 1_500_000_000);
    for (chain, day, second) in [
        (Local, 736_336, 86_399),
        (Mainnet, 736_336, 86_399),
        (Sandbox, 736_330, 299),
        (Testnet, 736_330, 299),
    ] {
        let mut q = WithdrawalQueueState::default();
        q.user_balances.insert(user, 10);
        let at = Time::new(day, second, 500_000_000);
        assert_eq!(q.queue_withdrawal(chain, ordinary, user, 3), Ok(at));
        assert_eq!(q.queue_withdrawal(chain, leap, user, 5), Ok(at));
        assert!(q.drain_mature_withdrawals(at).is_empty());
        assert_eq!(q.pending_wei(&user), 8);
        assert_eq!(
            q.drain_mature_withdrawals(Time::new(day, second, 500_000_001)),
            [
                QueuedWithdrawal { user, wei: 3 },
                QueuedWithdrawal { user, wei: 5 }
            ]
        );
        assert_eq!(q.user_balances[&user], 2);
        assert!(q.pending_by_user.is_empty());
    }
}

#[test]
fn only_overflowing_dates_use_the_maximum_bucket() {
    let mut q = WithdrawalQueueState::default();
    let user = [2; 20];
    q.user_balances.insert(user, 9);
    let max = Time::new(95_745_399, 86_399, 999_999_999);
    let before = Time::new(95_745_399, 86_099, 999_999_998);
    let overflow = Time::new(95_745_399, 86_100, 0);
    assert_eq!(
        q.queue_withdrawal(Testnet, before, user, 2),
        Ok(Time::new(95_745_399, 86_399, 999_999_998))
    );
    assert_eq!(q.queue_withdrawal(Testnet, overflow, user, 7), Ok(max));
    assert_eq!(
        q.drain_mature_withdrawals(max),
        [QueuedWithdrawal { user, wei: 2 }]
    );
    assert_eq!(
        q.queue_by_maturity[&max],
        [QueuedWithdrawal { user, wei: 7 }]
    );
    assert_eq!(q.pending_wei(&user), 7);
    assert_eq!(q.user_balances[&user], 7);
}

#[test]
fn lock_expires_at_equality_but_the_new_withdrawal_stays_pending() {
    let mut q = WithdrawalQueueState::default();
    let user = [3; 20];
    q.user_balances.insert(user, 1);
    q.lock_long_term(Mainnet, Time::new(736_329, 86_399, 1_000_000_000), user);
    let until = Time::new(736_695, 21_599, 0);
    assert_eq!(
        q.queue_withdrawal(Mainnet, Time::new(736_695, 21_598, 999_999_999), user, 1),
        Err(WithdrawalQueueError::LongTermStakingLocked { until })
    );
    let maturity = Time::new(736_702, 21_599, 0);
    assert_eq!(q.queue_withdrawal(Mainnet, until, user, 1), Ok(maturity));
    assert!(q.long_term_lockups.is_empty());
    assert!(q.drain_mature_withdrawals(maturity).is_empty());
    assert_eq!(q.pending_wei(&user), 1);
}
