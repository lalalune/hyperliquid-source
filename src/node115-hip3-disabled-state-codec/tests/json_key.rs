use node115_hip3_disabled_state_codec::{DisabledState, KeyError};

#[test]
fn scratch_text_and_colon_boundary() {
    let mut rest = &b" \r\n\t\"\\u006d\" \t: null}"[..];
    let state = DisabledState::read_json_key(&mut rest, |s| {
        *s = s.strip_prefix(b"\\u006d\"").unwrap();
        Ok::<_, ()>(String::from("m"))
    });
    assert_eq!(state, Ok(DisabledState::M));
    assert_eq!(rest, b" null}");
}

#[test]
fn errors_leave_unconsumed_bytes() {
    for (input, left, error) in [
        (" ", "", KeyError::Eof),
        (" }", "}", KeyError::ClosingBrace),
        ("\u{b}", "\u{b}", KeyError::ExpectedQuote),
        ("\"Na\"\t", "", KeyError::Eof),
        ("\"Na\" }", "}", KeyError::ExpectedColon),
    ] {
        let mut rest = input.as_bytes();
        let got = DisabledState::read_json_key(&mut rest, |s| {
            *s = s.strip_prefix(b"Na\"").unwrap();
            Ok::<_, ()>("Na")
        });
        assert_eq!(got, Err(error));
        assert_eq!(rest, left.as_bytes());
    }
    let mut rest = &b"\"M\" ?"[..];
    let got = DisabledState::read_json_key(&mut rest, |s| {
        *s = &s[2..];
        Ok::<_, ()>("M")
    });
    assert!(matches!(got, Err(KeyError::Unknown(_))));
    assert_eq!(rest, b" ?");
    let mut bad = &b"\"bad"[..];
    let got = DisabledState::read_json_key(&mut bad, |s| {
        *s = &s[1..];
        Err::<&str, _>(42)
    });
    assert_eq!(got, Err(KeyError::String(42)));
    assert_eq!(bad, b"ad");
}
