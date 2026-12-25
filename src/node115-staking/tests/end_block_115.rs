//! The staking work of whole blocks, against the vectors of `0x3c3f780` on target bytes.

use node115_staking::end_block::{Distributed, RewardBlock, Staged};

mod common;
use common::end_block_vectors::{cases, expected, lost, show_jail_history, show_state, total};

fn show_staged(staged: &Staged) -> String {
    let rows = match staged {
        // 0x3c3f93d..0x3c3f94c turns the word of the first case into that of the second.
        Staged::NotDue | Staged::Skipped => return "0x8000000000000001".into(),
        Staged::Rows(rows) => rows.iter(),
    };
    let row = |(v, wei): &([u8; 20], Option<u64>)| {
        format!("{:02x}:{}", v[0], wei.map_or("none".into(), |wei| wei.to_string()))
    };
    let rows: Vec<_> = rows.map(row).collect();
    format!("rows:{}", if rows.is_empty() { "-".into() } else { rows.join("+") })
}

fn show_distributed(distributed: &Distributed) -> String {
    let totals = match distributed {
        Distributed::NotDue | Distributed::Skipped => return "0x8000000000000001".into(),
        Distributed::Totals(totals) => totals.iter(),
    };
    let rows: Vec<_> = totals.map(|((u, flag), wei)| format!("{:02x}:{}:{wei}", u[0], u8::from(*flag))).collect();
    format!("ring:{}", if rows.is_empty() { "-".into() } else { rows.join("+") })
}

#[test]
fn blocks_leave_the_state_of_the_target() {
    let (mut blocks, mut decays) = (0, 0);
    for case in cases() {
        let mut s = case.state;
        let show = |s: &common::end_block_vectors::State| {
            show_state(&s.stakes, &s.stakes.user_balances, &s.lockups, &s.validators, &s.histories.stakes, &s.cycle)
        };
        assert_eq!(show(&s), expected(case.before).0, "{}", case.name);
        let before = total(&s.stakes, &s.stakes.user_balances, &s.cycle) - lost(case.name);
        for (step, block) in case.blocks.iter().enumerate() {
            let round = block.round;
            let input = RewardBlock {
                chain: s.chain,
                now: block.now,
                max_supply: block.supply,
                history: &s.histories.stakes,
                clock: round,
                validators: &s.validators,
            };
            let outcome = s.cycle.pay(input, &mut s.stakes, &mut s.lockups);
            s.histories.tick(&mut s.validators, round, round, s.limit, &s.stakes);
            if outcome.decay {
                s.stakes.decay_stakes();
                decays += 1;
            }
            let at = format!("{} block {step}", case.name);
            let due = |name: &str, due: bool| block.calls.contains(&format!("{name}:{}", u8::from(due)));
            assert!(due("stage", outcome.staged != Staged::NotDue), "{at}");
            assert!(due("distribute", outcome.distributed != Distributed::NotDue), "{at}");
            assert!(due("decay", outcome.decay), "{at}");
            assert_eq!(show_staged(&outcome.staged), block.staged, "{at}");
            assert_eq!(show_distributed(&outcome.distributed), block.delegated, "{at}");
            let (state, jails) = expected(block.after);
            assert_eq!(show(&s), state, "{at}");
            assert_eq!(show_jail_history(&s.histories.jailed), jails, "{at}");
            assert_eq!(total(&s.stakes, &s.stakes.user_balances, &s.cycle), before, "{at}");
            blocks += 1;
        }
    }
    assert_eq!((blocks, decays), (107, 8));
}
