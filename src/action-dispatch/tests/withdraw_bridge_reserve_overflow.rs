//! The bridge reserve guard of #115 `0x2c3edb0` saturates: `0x2c3f111` adds the
//! amount to the reserve, a carry jumps to `0x2c3f133`, which reports it and takes
//! u64::MAX (`cmovae` at `0x2c3f153`), and only `ja` against the bridge balance
//! (`0x2c3f15e`) refuses with 0x28. Rows `bridge_18446744073709551615_keeps_*` and
//! `bridge_18446744073709551614_keeps_*` of RE-011-node115-withdraw3/oracle.tsv
//! are the interpreted results.

use action_dispatch::{
    selection::DispatchError,
    withdraw::{self, Account, Gate, Refusal, Request},
};

fn gate(bridge_balance: u64, bridge_reserve: u64) -> Gate {
    Gate { bridge_balance, bridge_reserve: Some(bridge_reserve), fee: 1_000_000, ..Default::default() }
}

#[test]
fn an_overflowing_reserve_saturates_before_the_balance_compare() {
    let request = Request { destination: "0x0000000000000000000000000000000000000001", amount: "100", time: 1 };
    let account = Account { last_nonce: 0, withdrawable: 100_000_000 };
    let check = |gate: &Gate| withdraw::check(&request, gate, &account, None).map(|ok| (ok.amount, ok.net));

    // Exact headroom, one unit past it (a carry), and a full reserve all come to
    // u64::MAX, which a full bridge balance still covers.
    for reserve in [u64::MAX - 100_000_000, u64::MAX - 99_999_999, u64::MAX] {
        assert_eq!(check(&gate(u64::MAX, reserve)), Ok((100_000_000, 99_000_000)), "{reserve}");
    }
    // One unit less of balance refuses the saturated sum.
    let refused = Err(Refusal::Other(DispatchError::Rejected(0x28)));
    assert_eq!(check(&gate(u64::MAX - 1, u64::MAX - 99_999_999)), refused);
    assert_eq!(check(&gate(u64::MAX - 1, u64::MAX)), refused);
}
