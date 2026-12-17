use node115_builder_approval::{approve, Address, Status, Users};

fn addr(id: u8) -> Address {
    let mut out = [0u8; 20];
    out[19] = id;
    out
}

#[test]
fn status_discriminants_match_node115_values() {
    assert_eq!(Status::Accepted as u16, 0x1a2);
    assert_eq!(Status::TooMany as u16, 0x13c);
}

#[test]
fn missing_user_receives_empty_map_even_on_zero_removal() {
    let mut users = Users::new();
    assert_eq!(approve(&mut users, addr(1), addr(99), 0), Status::Accepted);
    assert!(users.contains_key(&addr(1)));
    assert!(users[&addr(1)].is_empty());
}

#[test]
fn eleventh_approval_succeeds_then_twelfth_and_existing_updates_fail_until_zero_removal() {
    let mut users = Users::new();
    let user = addr(1);
    // Insert 10 approvals (len 0..=9 -> accepted)
    for b in 1u8..=10 {
        assert_eq!(
            approve(&mut users, user, addr(b), u64::from(b) * 10),
            Status::Accepted
        );
    }
    assert_eq!(users[&user].len(), 10);

    // At len == 10 (not > 10), inserting an 11th distinct builder succeeds!
    assert_eq!(approve(&mut users, user, addr(11), u64::MAX), Status::Accepted);
    assert_eq!(users[&user].len(), 11);
    assert_eq!(users[&user][&addr(11)], u64::MAX);

    // At len == 11 (> 10), BOTH a 12th builder AND replacing an existing key fail with TooMany.
    assert_eq!(approve(&mut users, user, addr(12), 1), Status::TooMany);
    assert_eq!(approve(&mut users, user, addr(1), 999), Status::TooMany);
    assert_eq!(users[&user][&addr(1)], 10);

    // Zero fee removes even when count > 10, dropping back to 10 so a replacement now succeeds.
    assert_eq!(approve(&mut users, user, addr(11), 0), Status::Accepted);
    assert_eq!(users[&user].len(), 10);
    assert_eq!(approve(&mut users, user, addr(1), 999), Status::Accepted);
    assert_eq!(users[&user][&addr(1)], 999);
}

#[test]
fn per_user_maps_are_strictly_isolated() {
    let mut users = Users::new();
    for b in 1u8..=11 {
        assert_eq!(approve(&mut users, addr(1), addr(b), 1), Status::Accepted);
    }
    assert_eq!(approve(&mut users, addr(1), addr(12), 1), Status::TooMany);
    // Different user starts empty and accepts normally.
    assert_eq!(approve(&mut users, addr(2), addr(12), 42), Status::Accepted);
    assert_eq!(users[&addr(2)].get(&addr(12)), Some(&42));
}
