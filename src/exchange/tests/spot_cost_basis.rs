//! RE-010, node #115. The fill debits at 0x3c0e101 and 0x3c0e44d
//! share the proportional entry calculation at 0x3bfab15 in apply_delta.
//! Only the entry word is compared, using the pre-debit total.
use exchange::clearinghouse::spot_clearinghouse::SpotBalance;

#[test]
fn spot_cost_basis_divides_before_multiplying_and_truncates() {
    // At 29 remaining, binary64 (29 / 100) * 100 lands one ULP below 29.
    // Multiplying first or using exact integer division would keep 29.
    for (debit, expected) in [(70, 30), (71, 28), (72, 28)] {
        let mut balance = SpotBalance {
            total: 100,
            hold: 100,
            entry_ntl: 100,
        };
        balance
            .apply_delta(1, true, debit, true, |_| panic!("unexpected repricing"))
            .unwrap();
        assert_eq!(balance.entry_ntl, expected, "debit {debit}");
    }
}

#[test]
fn spot_cost_basis_checks_the_integer_limit_before_float_conversion() {
    // These adjacent integers round to the same binary64 value. Only the
    // lower one is scaled, and its rounded half exceeds the integer half.
    let limit = 184_467_440_737_095_516;
    for (entry_ntl, expected) in [(limit - 1, 92_233_720_368_547_760), (limit, limit)] {
        let mut balance = SpotBalance {
            total: 100,
            hold: 100,
            entry_ntl,
        };
        balance
            .apply_delta(1, true, 50, true, |_| panic!("unexpected repricing"))
            .unwrap();
        assert_eq!(balance.entry_ntl, expected, "entry {entry_ntl}");
    }
}
