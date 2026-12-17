//! RE-008 #3928, Linux x86-64 #115, SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! See RE-008-node115-staking-withdrawal-queue/completion-order.
use node115_staking::{
    JailingTime, PendingWithdrawalSummary, QueuedWithdrawal, StakingChain::Mainnet,
    WithdrawalQueueError, WithdrawalQueueState,
};

#[test]
fn completion_is_fifo_per_bucket_and_the_five_row_limit_is_per_user() {
    let mut q = WithdrawalQueueState::default();
    let a = [9; 20];
    let b = [1; 20];
    q.user_balances.extend([(a, 100), (b, 100)]);
    let now = JailingTime::new(739252, 0, 0);
    let next = JailingTime::new(739252, 0, 1);
    let mut expected = Vec::new();
    for (user, wei) in [(a, 8), (b, 3), (a, 4), (a, 7), (b, 1), (a, 2)] {
        q.queue_withdrawal(Mainnet, now, user, wei).unwrap();
        expected.push(QueuedWithdrawal { user, wei });
    }
    let later = q.queue_withdrawal(Mainnet, next, a, 6).unwrap();
    assert_eq!(
        q.queue_withdrawal(Mainnet, next, a, 1),
        Err(WithdrawalQueueError::TooManyConcurrentWithdrawals { pending_count: 5 })
    );
    // +1 ns releases the first bucket, leaving the second exactly at the cutoff.
    let paid = q.drain_mature_withdrawals_reporting(later, |_, _, _| panic!("unexpected borrow"));
    assert_eq!(paid, expected);
    assert_eq!(q.user_balances[&a], 79);
    assert_eq!(q.user_balances[&b], 96);
    assert!(!q.pending_by_user.contains_key(&b));
    assert_eq!(
        q.pending_by_user[&a],
        PendingWithdrawalSummary {
            pending_wei: 6,
            pending_count: 1
        }
    );
    q.queue_withdrawal(Mainnet, later, a, 73).unwrap();
    assert_eq!(q.pending_by_user[&a].pending_count, 2);
}

#[test]
fn pending_borrow_reports_even_for_skipped_rows_and_does_not_stop_payment() {
    let mut q = WithdrawalQueueState::default();
    let a = [1; 20];
    let b = [2; 20];
    let c = [3; 20];
    q.user_balances.extend([(a, 5), (b, 2), (c, 1)]);
    // Corrupt pending wei for A, absent summary for B, exact summary but short balance for C.
    q.pending_by_user.insert(
        a,
        PendingWithdrawalSummary {
            pending_wei: 4,
            pending_count: 2,
        },
    );
    q.pending_by_user.insert(
        c,
        PendingWithdrawalSummary {
            pending_wei: 2,
            pending_count: 1,
        },
    );
    let row = |user, wei| QueuedWithdrawal { user, wei };
    let at = |nanos| JailingTime::new(739259, 0, nanos);
    q.queue_by_maturity
        .insert(at(1), vec![row(b, 2), row(c, 2)]);
    q.queue_by_maturity
        .insert(at(0), vec![row(a, 6), row(a, 5)]);
    let mut reports = Vec::new();
    let paid = q.drain_mature_withdrawals_reporting(at(2), |kind, file, line| {
        reports.push((kind, file, line));
    });
    assert_eq!(paid, [row(a, 5), row(b, 2)]);
    assert_eq!(q.user_balances[&c], 1);
    assert!(q.pending_by_user.is_empty());
    assert!(q.queue_by_maturity.is_empty());
    assert_eq!(reports, [(0, "l1/src/qtys/impl_wei.rs", 6); 3]);
}
