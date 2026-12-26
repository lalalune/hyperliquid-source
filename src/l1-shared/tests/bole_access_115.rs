//! Independently interpreted #115 table dispatch and reserve lookups.
use l1_shared::state_guards::{BoleAccess, BoleOperation::*};

#[test]
fn access_and_simulation_match_both_reserve_layouts() {
    let mut vectors =
        include_str!("../../../research/work-items/RE-001-i3914-bole-access-115/vectors.tsv")
            .lines()
            .skip(1);
    for (tag, op) in [Borrow, Supply, Repay, Withdraw].into_iter().enumerate() {
        for bits in 0..16 {
            let settings = BoleAccess {
                block_borrow: bits & 1 != 0,
                require_supply_liquidity: bits & 2 != 0,
                enabled: bits & 4 != 0,
                block_borrow_and_withdraw: bits & 8 != 0,
            };
            for balance in [None, Some(0), Some(1), Some(u64::MAX)] {
                let mut lookups = 0;
                let status = match settings.check(op, || {
                    lookups += 1;
                    balance
                }) {
                    Ok(()) => 13,
                    Err(reason) => reason,
                };
                let amount = balance.map_or(-1, i128::from);
                let simulation = u8::from(settings.can_simulate(op));
                let row = format!("{tag}\t{bits}\t{amount}\t{status}\t{lookups}\t{simulation}");
                assert_eq!(vectors.next(), Some(row.as_str()), "{op:?} {settings:?}");
            }
        }
    }
    assert_eq!(vectors.next(), None);
}
