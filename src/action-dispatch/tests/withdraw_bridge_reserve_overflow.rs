use action_dispatch::{
    selection::DispatchError,
    withdraw::{self, Account, Gate, Refusal, Request},
};

#[test]
fn bridge_reserve_guard_rejects_overflowing_reserve_plus_amount() {
    let request = Request {
        destination: "0x0000000000000000000000000000000000000001",
        amount: "100",
        time: 1,
    };
    let gate = Gate {
        bridge_balance: u64::MAX,
        bridge_reserve: Some(u64::MAX),
        fee: 1_000_000,
        ..Default::default()
    };
    let account = Account {
        last_nonce: 0,
        withdrawable: 100_000_000,
    };

    assert_eq!(
        withdraw::check(&request, &gate, &account, None),
        Err(Refusal::Other(DispatchError::Rejected(0x28))),
        "bridge_reserve + amount overflows u64 and exceeds bridge_balance; must be rejected with 0x28"
    );

    // Boundary: exact remaining capacity (bridge_balance - bridge_reserve == amount) still succeeds.
    let exact_gate = Gate {
        bridge_balance: u64::MAX,
        bridge_reserve: Some(u64::MAX - 100_000_000),
        fee: 1_000_000,
        ..Default::default()
    };
    let ok = withdraw::check(&request, &exact_gate, &account, None)
        .expect("exact bridge headroom must still be accepted");
    assert_eq!(ok.amount, 100_000_000);
    assert_eq!(ok.net, 99_000_000);

    // One unit short of headroom (still overflows reserve + amount) must reject.
    let one_short_gate = Gate {
        bridge_balance: u64::MAX,
        bridge_reserve: Some(u64::MAX - 99_999_999),
        fee: 1_000_000,
        ..Default::default()
    };
    assert_eq!(
        withdraw::check(&request, &one_short_gate, &account, None),
        Err(Refusal::Other(DispatchError::Rejected(0x28)))
    );
}
