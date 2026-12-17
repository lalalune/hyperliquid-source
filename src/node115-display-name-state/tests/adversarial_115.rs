use node115_display_name_state::{set_name, Address, Status};
use std::collections::BTreeMap;

fn addr(id: u8) -> Address {
    let mut out = [0u8; 20];
    out[19] = id;
    out
}

#[test]
fn status_discriminants_match_node115_values() {
    assert_eq!(Status::Accepted as u16, 0x1a2);
    assert_eq!(Status::TooLong as u16, 0xe2);
    assert_eq!(Status::TooShort as u16, 0xe3);
    assert_eq!(Status::Duplicate as u16, 0xe4);
}

#[test]
fn utf8_byte_length_boundaries_and_empty_removal() {
    let mut names = BTreeMap::new();
    let u = addr(1);

    // 1 and 2 UTF-8 bytes -> TooShort
    assert_eq!(set_name(&mut names, u, "a".into()), Status::TooShort);
    assert_eq!(set_name(&mut names, u, "ab".into()), Status::TooShort);
    // 2-byte UTF-8 char ("é" = 2 bytes) is still TooShort; 3-byte char ("€" = 3 bytes) is Accepted!
    assert_eq!(set_name(&mut names, u, "é".into()), Status::TooShort);
    assert_eq!(set_name(&mut names, u, "€".into()), Status::Accepted);
    assert_eq!(names.get(&u).map(String::as_str), Some("€"));

    // 20 bytes accepted, 21 bytes rejected (including multibyte overflow: 7 × 3B = 21B > 20B)
    assert_eq!(set_name(&mut names, u, "a".repeat(20)), Status::Accepted);
    assert_eq!(set_name(&mut names, u, "a".repeat(21)), Status::TooLong);
    assert_eq!(set_name(&mut names, u, "€".repeat(7)), Status::TooLong);
    assert_eq!(names.get(&u).map(String::as_str), Some("a".repeat(20).as_str()));

    // Empty string clears existing name (and succeeds idempotently when absent)
    assert_eq!(set_name(&mut names, u, String::new()), Status::Accepted);
    assert!(!names.contains_key(&u));
    assert_eq!(set_name(&mut names, u, String::new()), Status::Accepted);
}

#[test]
fn caller_own_existing_name_triggers_duplicate_and_case_is_exact() {
    let mut names = BTreeMap::new();
    let u1 = addr(1);
    let u2 = addr(2);

    assert_eq!(set_name(&mut names, u1, "Alice".into()), Status::Accepted);
    // Re-submitting the caller's own existing name hits Duplicate (exact #115 scan includes self).
    assert_eq!(set_name(&mut names, u1, "Alice".into()), Status::Duplicate);
    // Another user also hits Duplicate.
    assert_eq!(set_name(&mut names, u2, "Alice".into()), Status::Duplicate);
    // Case differs -> distinct UTF-8 bytes -> Accepted.
    assert_eq!(set_name(&mut names, u2, "alice".into()), Status::Accepted);
}

#[test]
fn length_checks_precede_duplicate_scan() {
    let mut names = BTreeMap::new();
    let u1 = addr(1);
    // Even if a pre-populated invalid state contained a 2-byte or 21-byte value, length checks fire first.
    names.insert(u1, "ab".into());
    assert_eq!(set_name(&mut names, addr(2), "ab".into()), Status::TooShort);
    names.insert(u1, "x".repeat(21));
    assert_eq!(
        set_name(&mut names, addr(2), "x".repeat(21)),
        Status::TooLong
    );
}
