#![forbid(unsafe_code)]

use node115_staking_error_text::{
    is_selected_arm, manual_unjail_interval_seconds, static_text, JAILED_UNTIL_DISCRIMINANT,
    JAILED_UNTIL_LITERALS, JAILED_UNTIL_TEMPLATE, MANUAL_UNJAIL_DISCRIMINANT,
    MANUAL_UNJAIL_INTERVAL_BITS, MANUAL_UNJAIL_LITERALS, MANUAL_UNJAIL_TEMPLATE, STATIC_ARMS,
};

#[test]
fn static_arms_are_strictly_sorted_unique_and_non_empty() {
    assert_eq!(STATIC_ARMS.len(), 13);
    for w in STATIC_ARMS.windows(2) {
        assert!(w[0].discriminant < w[1].discriminant);
    }
    for arm in STATIC_ARMS {
        assert!(!arm.text.is_empty());
        assert_eq!(static_text(arm.discriminant), Some(arm.text));
        assert!(is_selected_arm(arm.discriminant));
    }
}

#[test]
fn dynamic_discriminants_159_and_160_are_selected_without_static_text() {
    assert_eq!(MANUAL_UNJAIL_DISCRIMINANT, 159);
    assert_eq!(JAILED_UNTIL_DISCRIMINANT, 160);
    assert_eq!(static_text(159), None);
    assert_eq!(static_text(160), None);
    assert!(is_selected_arm(159));
    assert!(is_selected_arm(160));
    assert_eq!(manual_unjail_interval_seconds().to_bits(), MANUAL_UNJAIL_INTERVAL_BITS);
    assert_eq!(manual_unjail_interval_seconds(), 300.0);
}

#[test]
fn templates_decode_length_prefixed_literals_and_0xc0_markers() {
    // MANUAL_UNJAIL_TEMPLATE: 0x24 + 36B literal + 0xc0 + 0x08 + 8B literal + 0x00
    assert_eq!(MANUAL_UNJAIL_TEMPLATE[0] as usize, MANUAL_UNJAIL_LITERALS[0].len());
    assert_eq!(
        &MANUAL_UNJAIL_TEMPLATE[1..1 + MANUAL_UNJAIL_LITERALS[0].len()],
        MANUAL_UNJAIL_LITERALS[0].as_bytes()
    );
    let marker_idx = 1 + MANUAL_UNJAIL_LITERALS[0].len();
    assert_eq!(MANUAL_UNJAIL_TEMPLATE[marker_idx], 0xc0);
    assert_eq!(MANUAL_UNJAIL_TEMPLATE[marker_idx + 1] as usize, MANUAL_UNJAIL_LITERALS[1].len());
    assert_eq!(*MANUAL_UNJAIL_TEMPLATE.last().unwrap(), 0x00);

    // JAILED_UNTIL_TEMPLATE: 0x0d + 13B literal + 0xc0 + 0x00
    assert_eq!(JAILED_UNTIL_TEMPLATE[0] as usize, JAILED_UNTIL_LITERALS[0].len());
    assert_eq!(
        &JAILED_UNTIL_TEMPLATE[1..1 + JAILED_UNTIL_LITERALS[0].len()],
        JAILED_UNTIL_LITERALS[0].as_bytes()
    );
    assert_eq!(JAILED_UNTIL_TEMPLATE[1 + JAILED_UNTIL_LITERALS[0].len()], 0xc0);
    assert_eq!(*JAILED_UNTIL_TEMPLATE.last().unwrap(), 0x00);
}

#[test]
fn unselected_boundary_discriminants_return_none_and_false() {
    for d in [0u16, 50, 52, 158, 161, 183, 185, 266, 271, 305, 307, 323, 326, 357, 359, u16::MAX] {
        assert_eq!(static_text(d), None, "unexpected static text for {d}");
        assert!(!is_selected_arm(d), "unexpected selected arm for {d}");
    }
}
