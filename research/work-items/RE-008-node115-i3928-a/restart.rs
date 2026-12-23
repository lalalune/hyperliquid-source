use super::NodeEngine;
use global_constants::ChainName;
use node115_staking::delegation::ActiveValidatorStake;
use node115_staking::jailing::JailingTime;
use node115_staking::withdrawal_queue::{QueuedWithdrawal as Row, WithdrawalQueueState as Queue};
use std::collections::BTreeMap;
use std::path::Path;

type Balances = BTreeMap<[u8; 20], u64>;

// Compact in input order. A failed debit consumes the row but leaves the
// remaining liquid stake available to subsequent rows, even for the same key.
fn settle(liquid: &mut Balances, rows: &mut Vec<Row>) {
    let mut write = 0;
    for read in 0..rows.len() {
        let row = rows[read];
        let Some(account) = liquid.get_mut(&row.user) else {
            continue;
        };
        if *account < row.wei {
            continue;
        }
        *account -= row.wei;
        rows[write] = row;
        write += 1;
    }
    rows.truncate(write);
}

// Consume reservations for the entire due prefix before filtering debits.
// The reporting side effect for damaged pending totals is outside this model.
fn finalize(q: &mut Queue, now: JailingTime) -> Vec<Row> {
    let mut batch = Vec::new();
    while q
        .queue_by_maturity
        .first_key_value()
        .is_some_and(|(at, _)| *at < now)
    {
        let (_, rows) = q.queue_by_maturity.pop_first().unwrap();
        for row in &rows {
            if let Some(reserved) = q.pending_by_user.get_mut(&row.user) {
                if reserved.pending_count > 1 {
                    reserved.pending_count -= 1;
                    reserved.pending_wei = reserved.pending_wei.saturating_sub(row.wei);
                } else {
                    q.pending_by_user.remove(&row.user);
                }
            }
        }
        batch.extend(rows);
    }
    settle(&mut q.user_balances, &mut batch);
    batch
}

fn rows(s: &str) -> Vec<Row> {
    s.split(',')
        .filter(|r| *r != "-")
        .map(|r| {
            let (user, amount) = r.split_once(':').unwrap();
            Row {
                user: [user.parse().unwrap(); 20],
                wei: amount.parse().unwrap(),
            }
        })
        .collect()
}

fn balances(s: &str) -> Balances {
    rows(s).into_iter().map(|r| (r.user, r.wei)).collect()
}

fn time(seconds: u32, nanos: u32) -> JailingTime {
    JailingTime::new(739_252, seconds, nanos)
}

#[test]
fn restart() {
    let tmp = std::env::var_os("I3928").unwrap();
    let dir = Path::new(&tmp);
    let oracle = std::fs::read_to_string(dir.join("filter.log")).unwrap();
    let mut mixed = None;
    for line in oracle.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [name, initial, input, expected, remaining] = fields[..] else {
            panic!("bad row")
        };
        let mut liquid = balances(initial);
        let mut batch = rows(input);
        let expected = rows(expected);
        let remaining = balances(remaining);
        settle(&mut liquid, &mut batch);
        assert_eq!(batch, expected, "{name}");
        assert_eq!(liquid, remaining, "{name}");
        if name == "mixed" {
            mixed = Some((balances(initial), rows(input), expected, remaining));
        }
        println!(
            "filter {name} matched {} paid rows and {} balances",
            batch.len(),
            liquid.len()
        );
    }
    assert_eq!(oracle.lines().count(), 5);
    let (initial, input, paid, remaining) = mixed.unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir.join("state")).unwrap();
    let mut e = open();
    for (key, stake) in [(41, 71), (42, 80)] {
        e.l1_validators_mut().members.insert([key; 20]);
        e.delegations_mut().active_stakes.insert(
            [key; 20],
            ActiveValidatorStake {
                epoch_min_stake: stake - 1,
                current_stake: stake,
            },
        );
    }
    let active = e.delegations().active_stakes.clone();
    let members = e.l1_validators().clone();
    for (&user, &wei) in &initial {
        e.credit_staking_balance(user, wei);
    }
    // Reserve against sufficient funds first. Inject the reduced balances
    // directly to reproduce a shortfall without assuming a live action path.
    e.credit_staking_balance([6; 20], 7);
    e.credit_staking_balance([2; 20], 3);
    for row in input {
        assert_eq!(
            e.queue_staking_withdrawal(time(0, 0), row.user, row.wei)
                .unwrap(),
            time(300, 0)
        );
    }
    assert_eq!(
        e.queue_staking_withdrawal(time(100, 0), [9; 20], 8)
            .unwrap(),
        time(400, 0)
    );
    e.ledgers.withdrawals.user_balances = initial.clone();
    e.refresh_state_root();
    let mut model = e.ledgers.withdrawals.clone();
    for at in [
        time(150, 0),
        time(300, 0),
        time(300, 1),
        time(400, 0),
        time(400, 1),
        time(500, 0),
    ] {
        let expected = finalize(&mut model, at);
        let got = e.drain_mature_staking_withdrawals(at);
        assert_eq!(got, expected);
        if at == time(300, 1) {
            assert_eq!(got, paid);
            assert_eq!(model.user_balances, remaining);
            assert!(model.pending_by_user.len() == 1, "future reservation lost");
            assert_eq!(model.pending_wei(&[9; 20]), 8);
            assert_eq!(model.pending_by_user[&[9; 20]].pending_count, 1);
            assert_eq!(
                initial.values().map(|&n| n as u128).sum::<u128>(),
                remaining.values().map(|&n| n as u128).sum::<u128>()
                    + got.iter().map(|r| r.wei as u128).sum::<u128>()
            );
        } else if at == time(400, 1) {
            assert_eq!(
                got,
                [Row {
                    user: [9; 20],
                    wei: 8
                }]
            );
        } else {
            assert!(got.is_empty());
        }
        assert_eq!(e.ledgers.withdrawals, model);
        let root = e.abci_state_root();
        e.persist_checkpoint().unwrap();
        drop(e);
        e = open();
        assert_eq!(e.abci_state_root(), root);
        assert_eq!(e.ledgers.withdrawals, model);
        assert_eq!(e.delegations().active_stakes, active);
        assert_eq!(e.l1_validators(), &members);
        println!(
            "restored {}s+{}ns paid={} pending_users={} buckets={} validators={}",
            at.seconds,
            at.nanos,
            got.len(),
            model.pending_by_user.len(),
            model.queue_by_maturity.len(),
            active.len()
        );
    }
    assert!(model.queue_by_maturity.is_empty() && model.pending_by_user.is_empty());
}
