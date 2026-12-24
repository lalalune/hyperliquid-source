use node115_leverage_aggregate::{update, Address, Fault, Row, User};
use node115_leverage_aggregate::RowMap;

fn make_users(addr: Address, asset: u64, row: Row, aggregate: u64) -> RowMap<Address, User> {
    RowMap::from([(
        addr,
        User {
            assets: RowMap::from([(asset, row)]),
            aggregate,
        },
    )])
}

#[test]
fn missing_keys_and_unchanged_leverage_are_noops_even_at_zero() {
    let addr = [0x11; 20];
    let row = Row {
        price: 100,
        side_values: [500, 600],
        side_quantities: [10, 10],
        size: 5,
        leverage: 0,
    };
    let mut users = make_users(addr, 7, row.clone(), 999);
    assert_eq!(update(&mut users, &[0x22; 20], 7, 10), Ok(()));
    assert_eq!(update(&mut users, &addr, 8, 10), Ok(()));
    // Unchanged leverage == 0 exits before OldLeverageZero division!
    assert_eq!(update(&mut users, &addr, 7, 0), Ok(()));
    assert_eq!(users[&addr].aggregate, 999);
    assert_eq!(users[&addr].assets[&7], row);
}

#[test]
fn old_zero_preserves_state_while_new_zero_writes_before_fault() {
    let addr = [0x33; 20];
    let mut users_old = make_users(
        addr,
        1,
        Row {
            price: 10,
            side_values: [1_000, 0],
            side_quantities: [0, 0],
            size: 1,
            leverage: 0,
        },
        500,
    );
    assert_eq!(update(&mut users_old, &addr, 1, 5), Err(Fault::OldLeverageZero));
    assert_eq!(users_old[&addr].assets[&1].leverage, 0);
    assert_eq!(users_old[&addr].aggregate, 500);

    let mut users_new = make_users(
        addr,
        1,
        Row {
            price: 10,
            side_values: [1_000, 0],
            side_quantities: [0, 0],
            size: 1,
            leverage: 5,
        },
        500,
    );
    assert_eq!(update(&mut users_new, &addr, 1, 0), Err(Fault::NewLeverageZero));
    assert_eq!(users_new[&addr].assets[&1].leverage, 0);
    assert_eq!(users_new[&addr].aggregate, 500);
}

#[test]
fn extreme_i64_min_size_and_u64_max_aggregate_saturate_without_panic() {
    let addr = [0x44; 20];
    let mut users = make_users(
        addr,
        0,
        Row {
            price: u64::MAX,
            side_values: [u64::MAX, u64::MAX],
            side_quantities: [u64::MAX, u64::MAX],
            size: i64::MIN,
            leverage: 2,
        },
        u64::MAX,
    );
    assert_eq!(update(&mut users, &addr, 0, 1), Ok(()));
    assert_eq!(users[&addr].aggregate, u64::MAX);
    assert_eq!(users[&addr].assets[&0].leverage, 1);

    // Saturating subtraction at 0 when decreasing margin contribution.
    let mut users_zero = make_users(
        addr,
        0,
        Row {
            price: 10,
            side_values: [1_000, 0],
            side_quantities: [0, 0],
            size: 5,
            leverage: 2,
        },
        10,
    );
    assert_eq!(update(&mut users_zero, &addr, 0, 10), Ok(()));
    // 10.saturating_sub(500).saturating_add(100) == 100
    assert_eq!(users_zero[&addr].aggregate, 100);
}

#[test]
fn opposite_side_candidate_guards_fall_back_to_base() {
    let addr = [0x55; 20];
    // quantity > opposite triggers fallback to base (= 200)
    let mut users = make_users(
        addr,
        3,
        Row {
            price: 10,
            side_values: [200, 50],
            side_quantities: [0, 100],
            size: 1,
            leverage: 2,
        },
        100,
    );
    assert_eq!(update(&mut users, &addr, 3, 4), Ok(()));
    // old = 200/2 = 100, new = 200/4 = 50 -> 100 - 100 + 50 = 50
    assert_eq!(users[&addr].aggregate, 50);
}
