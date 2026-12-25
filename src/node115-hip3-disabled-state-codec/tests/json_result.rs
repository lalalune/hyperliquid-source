use node115_hip3_disabled_state_codec::DisabledState;

#[test]
fn json_result_and_unknown_variant() {
    for (tag, name) in ["Na", "UserDisabled", "ValidatorDisabled", "m"]
        .iter()
        .enumerate()
    {
        assert_eq!(DisabledState::visit_str(name).unwrap() as usize, tag);
    }
    for text in ["", "M", "Na\0", "ValidatorDisableD", "é\n`"] {
        assert_eq!(DisabledState::visit_str(text).unwrap_err().0,
                   format!("unknown variant `{text}`, expected one of `Na`, `UserDisabled`, `ValidatorDisabled`, `m`"));
    }
}
