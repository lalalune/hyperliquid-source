// SPDX-License-Identifier: MIT
// Target-grounded exhaustive and adversarial tests for node115-hip3-disabled-state-codec
// (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_hip3_disabled_state_codec::DisabledState;

#[test]
fn exhaustive_u8_tag_decoding_and_tagged_result_words() {
    for tag in 0_u8..=u8::MAX {
        match tag {
            0 => assert_eq!(DisabledState::from_tag(tag), Some(DisabledState::Na)),
            1 => assert_eq!(DisabledState::from_tag(tag), Some(DisabledState::UserDisabled)),
            2 => assert_eq!(DisabledState::from_tag(tag), Some(DisabledState::ValidatorDisabled)),
            3 => assert_eq!(DisabledState::from_tag(tag), Some(DisabledState::M)),
            _ => assert_eq!(DisabledState::from_tag(tag), None),
        }
    }
    assert_eq!(DisabledState::Na.tagged_result_word(), 0x0009);
    assert_eq!(DisabledState::UserDisabled.tagged_result_word(), 0x0109);
    assert_eq!(DisabledState::ValidatorDisabled.tagged_result_word(), 0x0209);
    assert_eq!(DisabledState::M.tagged_result_word(), 0x0309);
}

#[test]
fn from_name_rejects_case_whitespace_and_nul_variants() {
    for bad in [
        "",
        "na",
        "NA",
        "Na ",
        " Na",
        "M",
        "m\0",
        "userDisabled",
        "UserDisabled\n",
        "ValidatorDisabled ",
        "Disabled",
    ] {
        assert_eq!(DisabledState::from_name(bad), None, "must reject {bad:?}");
    }
}

#[test]
fn append_json_preserves_existing_prefix_bytes() {
    let mut buf = b"{\"state\":".to_vec();
    DisabledState::ValidatorDisabled.append_json(&mut buf);
    buf.push(b'}');
    assert_eq!(buf, br#"{"state":"ValidatorDisabled"}"#);
}
