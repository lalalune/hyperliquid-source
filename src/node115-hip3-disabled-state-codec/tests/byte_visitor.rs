use node115_hip3_disabled_state_codec::DisabledState;

#[test]
fn byte_visitor_preserves_names_and_reports_lossy_input() {
    for tag in 0..4 {
        let state = DisabledState::from_tag(tag).unwrap();
        assert_eq!(
            DisabledState::visit_bytes(state.name().as_bytes()),
            Ok(state)
        );
    }
    for (input, shown) in [
        (&b""[..], ""),
        (b"Na\0", "Na\0"),
        (b"\xffm", "�m"),
        (b"m\xe2\x82", "m�"),
        (b"\xed\xa0\x80", "���"),
        (b"`\xc3\xa9", "`é"),
    ] {
        assert_eq!(
            DisabledState::visit_bytes(input).unwrap_err(),
            format!("unknown variant `{shown}`, expected one of `Na`, `UserDisabled`, `ValidatorDisabled`, `m`")
        );
    }
}
