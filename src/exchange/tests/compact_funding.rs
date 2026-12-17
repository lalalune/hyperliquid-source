use exchange::{
    funding_settlement::{CompactFundingAccount, CompactFundingLedger},
    funding_settlement_user::{Position, Timestamp},
};
use std::collections::VecDeque;

// RE-010-node115-exchange-funding/compact-ledger, target case 24.
#[test]
fn filtered_residual_revisits_asset_four_across_the_wrap() {
    let mut ledger = CompactFundingLedger {
        active_users: Some([[1; 20]].into()),
        absolute_sizes: (0..5).map(|asset| (asset, i64::MIN)).collect(),
        ..Default::default()
    };
    for (j, id) in [3, 2, 1].into_iter().enumerate() {
        let mut positions = VecDeque::with_capacity(5);
        let head = (4 + j) % 5;
        for slot in 0..5 {
            let asset = (slot + 5 - head) % 5;
            let size = match asset {
                0 => 0,
                4 if id == 1 => 10,
                4 => 2,
                _ => -1,
            };
            positions.push_back((
                asset as u64,
                Position {
                    margin_mode: ((asset + j) % 2) as u8,
                    isolated_balance: 200 + asset as i64,
                    size,
                    funding_accumulators: [-3, 4, 5],
                },
            ));
            ledger.zero_leverage.insert(([id; 20], asset as u64));
        }
        for _ in 0..head {
            let row = positions.pop_front().unwrap();
            positions.push_back(row);
        }
        ledger.accounts.insert(
            [id; 20],
            CompactFundingAccount {
                positions,
                cross_balance: 100 + j as i64,
            },
        );
    }
    let stamp = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    let rates = (0..5).map(|asset| (asset, 0.5)).collect();
    let out = ledger.distribute(&rates, &[20; 5], Some(stamp)).unwrap();
    assert_eq!(
        out.records.iter().map(|r| r.payment).collect::<Vec<_>>(),
        [10, 10, 10, -100]
    );
    assert_eq!((out.total_payment, out.saturations), (-70, 1));
    assert_eq!(out.adjustment.unwrap().asset, 4);
    assert_eq!(ledger.touched, [[1; 20]].into());
    assert_eq!(ledger.absolute_sizes[&4], i64::MIN + 10);
    let selected = &ledger.accounts[&[1; 20]];
    let tail = selected.positions.as_slices().1;
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].0, 4);
    assert_eq!(tail[0].1.funding_accumulators, [97, 104, 105]);
    assert_eq!(selected.cross_balance, 82);
    assert_eq!(ledger.accounts[&[2; 20]].cross_balance, 101);
    assert_eq!(ledger.accounts[&[3; 20]].cross_balance, 100);
}
