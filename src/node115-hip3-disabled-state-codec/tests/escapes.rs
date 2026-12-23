use node115_hip3_disabled_state_codec::{DisabledState, KeyError, StringError};

#[test]
fn escaped_key_visits_decoded_name() {
    let mut i = 1;
    let state = DisabledState::read_json_key_str(r#"{"N\u0061":1}"#, &mut i, |s| {
        *s = s.strip_prefix("0061").unwrap();
        Ok::<_, ()>('a')
    });
    assert_eq!(state, Ok(DisabledState::Na));
    assert_eq!(i, 11);
}

#[test]
fn escape_failures_stop_at_offending_byte() {
    for (s, expected, n) in [
        ("{\"x\n\"", StringError::Control, 4),
        ("{\"\\q\"", StringError::InvalidEscape, 4),
        ("{\"\\", StringError::Eof, 3),
        ("{\"\\u0", StringError::Unicode(()), 5),
    ] {
        let mut i = 1;
        let e = DisabledState::read_json_key_str(s, &mut i, |s| {
            *s = &s[1..];
            Err(())
        })
        .unwrap_err();
        assert_eq!(i, n);
        assert_eq!(e.error, KeyError::String(expected));
        assert_eq!(
            (e.line, e.column),
            if s.contains('\n') { (2, 0) } else { (1, n) }
        );
    }
}
